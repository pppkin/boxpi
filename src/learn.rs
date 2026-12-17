//! `boxpi learn`: derive an `apps/<program>.toml` compatibility patch from
//! what the app actually tried to do inside the current policy.
//!
//! Learn is deliberately **observational only**:
//!   * it runs the payload under the *unchanged* profile + existing app patch
//!     (never a relaxed sandbox);
//!   * it only prints suggestions for a human to review — it never edits
//!     profiles, never writes an app file and never unmasks a secret.
//!
//! Trace sources:
//!   * macOS: Seatbelt `deny` reports from the unified log
//!     (`subsystem == "com.apple.sandbox.reporting"`, process group of the
//!     payload), plus a before/after snapshot of the private HOME to spot paths
//!     where the box created a private copy shadowing an existing host path.
//!   * Linux: there is no Seatbelt-style deny log, so learn reports writes that
//!     landed in the overlay upper (host-invisible) and leaves denial tracing to
//!     the macOS backend for now.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::policy::Spec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    pub pid: i32,
    pub op: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shadow {
    pub rel: String,
    pub masked: bool,
    pub hard_secret: bool,
}

#[derive(Debug, Default)]
pub struct Report {
    pub denials_seen: usize,
    pub pids_seen: usize,
    /// host-home relative suggestions, `~/...` -> op -> count
    pub rw: BTreeMap<String, BTreeMap<String, usize>>,
    pub ro: BTreeMap<String, BTreeMap<String, usize>>,
    /// masked files the app tried to read (non-hard): `narrow` candidates
    pub narrow: BTreeMap<String, BTreeMap<String, usize>>,
    /// masked files that are hard secrets: never unmaskable
    pub masked_hard: BTreeMap<String, BTreeMap<String, usize>>,
    /// other masked/protected reads (directories, state, sockets)
    pub masked_reads: BTreeMap<String, BTreeMap<String, usize>>,
    /// writes denied by a mask or the exec surface (masks win over grants)
    pub masked_writes: BTreeMap<String, BTreeMap<String, usize>>,
    /// denials an apps/*.toml patch cannot express (backend/profile gap)
    pub backend_gaps: BTreeMap<(String, String), usize>,
    /// macOS mach-lookup services that an apps/*.toml `mach` field can grant
    /// (concrete, valid, non-hard-denied name -> count)
    pub mach: BTreeMap<String, usize>,
    /// profile-level capabilities (mach-lookup, network, sysctl, ...)
    pub profile_level: BTreeMap<String, usize>,
    /// denied writes outside $HOME (learn refuses to propose system grants)
    pub outside_home: BTreeMap<(String, String), usize>,
    /// private-HOME entries created this run that shadow an existing host path
    pub shadows: Vec<Shadow>,
    /// Linux overlay upper buckets: host-invisible writes from this run
    pub upper_writes: Vec<(String, usize)>,
}

fn inc_raw(m: &mut BTreeMap<String, BTreeMap<String, usize>>, path: String, op: &str) {
    *m.entry(path).or_default().entry(op.to_string()).or_insert(0) += 1;
}

fn tilde(host_home: &Path, p: &Path) -> String {
    match p.strip_prefix(host_home) {
        Ok(r) if !r.as_os_str().is_empty() => format!("~/{}", r.display()),
        _ => p.display().to_string(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MaskKind {
    Read,
    Exec,
}

struct MaskHit {
    kind: MaskKind,
    hard: bool,
}

fn canon(p: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(p).ok()
}

fn eq_or_under(p: &Path, root: &Path) -> bool {
    if p == root || p.starts_with(root) {
        return true;
    }
    if let (Some(pc), Some(rc)) = (canon(p), canon(root)) {
        if pc == rc || pc.starts_with(&rc) {
            return true;
        }
    }
    false
}

/// Deepest mask rule matching `p`, if any.
fn mask_hit(spec: &Spec, p: &Path) -> Option<MaskHit> {
    let mut best: Option<(usize, &Path, MaskKind)> = None;
    let lists: [(&[PathBuf], MaskKind); 4] = [
        (&spec.mask_read_dirs, MaskKind::Read),
        (&spec.mask_read_files, MaskKind::Read),
        (&spec.mask_exec_dirs, MaskKind::Exec),
        (&spec.mask_exec_files, MaskKind::Exec),
    ];
    for (paths, kind) in lists {
        for d in paths {
            if eq_or_under(p, d) {
                let n = d.components().count();
                if best.map(|(bn, _, _)| n > bn).unwrap_or(true) {
                    best = Some((n, d.as_path(), kind));
                }
            }
        }
    }
    best.map(|(_, d, kind)| {
        let hard = kind == MaskKind::Read
            && (crate::policy::hard_secret(p) || crate::policy::hard_secret(d));
        MaskHit { kind, hard }
    })
}

/// Nearest existing directory inside `$HOME` that could be granted instead of
/// the denied leaf path. Never returns `$HOME` itself or anything outside it.
fn suggest_dir(host_home: &Path, target: &Path) -> Option<PathBuf> {
    if !target.starts_with(host_home) || target == host_home {
        return None;
    }
    let mut cur = if target.is_dir() {
        target.to_path_buf()
    } else {
        target.parent()?.to_path_buf()
    };
    while cur != host_home && !cur.is_dir() {
        cur = cur.parent()?.to_path_buf();
    }
    if cur == host_home || !cur.starts_with(host_home) {
        return None;
    }
    let state = crate::state::state_root();
    if eq_or_under(&cur, &state) {
        return None;
    }
    Some(cur)
}

fn is_tty_dev(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s == "/dev/tty" || s == "/dev/null" || s.starts_with("/dev/ttys") || s.starts_with("/dev/pty")
}

/// Baseline macOS noise every process produces under `(deny default)`; not
/// actionable and never an app-compat grant.
fn is_known_noise(target: &str) -> bool {
    matches!(target, "/dev/dtracehelper") || target.is_empty()
}

/// Classify captured denials into grant suggestions and non-grantable buckets.
pub fn analyze(spec: &Spec, denials: &[Denial]) -> Report {
    let mut r = Report::default();
    let host_home = spec.host_home.as_path();
    let state = crate::state::state_root();
    for d in denials {
        let op = d.op.as_str();
        let target = d.target.as_str();
        if op.starts_with("file-write") {
            if target.is_empty() {
                *r.profile_level.entry(op.to_string()).or_insert(0) += 1;
                continue;
            }
            if is_known_noise(target) {
                continue;
            }
            let p = PathBuf::from(target);
            if is_tty_dev(&p) {
                *r.profile_level.entry(format!("{op} {target}")).or_insert(0) += 1;
                continue;
            }
            if let Some(hit) = mask_hit(spec, &p) {
                let key = tilde(host_home, &p);
                inc_raw(&mut r.masked_writes, key, op);
                let _ = hit.kind;
                continue;
            }
            if eq_or_under(&p, &state) {
                inc_raw(&mut r.masked_reads, target.to_string(), op);
                continue;
            }
            if p.starts_with(host_home) {
                if let Some(dir) = suggest_dir(host_home, &p) {
                    inc_raw(&mut r.rw, tilde(host_home, &dir), op);
                } else {
                    *r.outside_home.entry((op.to_string(), target.to_string())).or_insert(0) += 1;
                }
            } else {
                *r.outside_home.entry((op.to_string(), target.to_string())).or_insert(0) += 1;
            }
        } else if op.starts_with("file-read") {
            if target.is_empty() {
                *r.profile_level.entry(op.to_string()).or_insert(0) += 1;
                continue;
            }
            let p = PathBuf::from(target);
            if let Some(hit) = mask_hit(spec, &p) {
                if hit.kind == MaskKind::Read && hit.hard {
                    inc_raw(&mut r.masked_hard, tilde(host_home, &p), op);
                } else if hit.kind == MaskKind::Read && p.is_file() {
                    inc_raw(&mut r.narrow, tilde(host_home, &p), op);
                } else {
                    inc_raw(&mut r.masked_reads, tilde(host_home, &p), op);
                }
                continue;
            }
            if eq_or_under(&p, &state) || target.ends_with(".sock") || target.contains("docker.sock") {
                inc_raw(&mut r.masked_reads, target.to_string(), op);
                continue;
            }
            if p.starts_with(host_home) {
                if let Some(dir) = suggest_dir(host_home, &p) {
                    inc_raw(&mut r.ro, tilde(host_home, &dir), op);
                } else {
                    *r.outside_home.entry((op.to_string(), target.to_string())).or_insert(0) += 1;
                }
            } else {
                *r.outside_home.entry((op.to_string(), target.to_string())).or_insert(0) += 1;
            }
        } else if op.starts_with("file-ioctl") {
            // Not expressible in apps/*.toml: this is the terminal raw-mode /
            // backend-gap class (node setRawMode EPERM).
            *r.backend_gaps
                .entry((op.to_string(), target.to_string()))
                .or_insert(0) += 1;
        } else if op.starts_with("mach-lookup") || op.starts_with("mach-register") {
            // Seatbelt reports an XPC lookup as `com.apple.foo (xpc)`; the
            // annotation is not part of the service name.
            let name = target.trim().strip_suffix(" (xpc)").unwrap_or(target.trim());
            // Concrete mach-lookup names an app patch can grant go to `mach`;
            // hard-denied services and mach-register stay profile-level.
            if op.starts_with("mach-lookup")
                && crate::policy::valid_mach_name(name)
                && !crate::policy::hard_deny_mach(name)
            {
                *r.mach.entry(name.to_string()).or_insert(0) += 1;
            } else {
                *r.profile_level
                    .entry(format!("{op} {target}").trim_end().to_string())
                    .or_insert(0) += 1;
            }
        } else if op.starts_with("network") {
            *r.profile_level
                .entry(format!("{op} {target}").trim_end().to_string())
                .or_insert(0) += 1;
        } else if matches!(
            op,
            "sysctl-read" | "system-info" | "process-exec*" | "process-fork" | "signal"
                | "ipc-posix-shm" | "iokit-open" | "user-preference-read" | "lsopen"
        ) {
            *r.profile_level.entry(op.to_string()).or_insert(0) += 1;
        } else if op.starts_with("iokit") {
            *r.profile_level
                .entry(format!("{op} {target}").trim_end().to_string())
                .or_insert(0) += 1;
        } else {
            *r.profile_level
                .entry(format!("{op} {target}").trim_end().to_string())
                .or_insert(0) += 1;
        }
    }
    r
}

// ---- macOS live deny trace -------------------------------------------------

/// Parse one unified-log line:
/// `... [com.apple.sandbox.reporting:violation] Sandbox: sh(25550) deny(1) file-write-data /tmp/x`
pub fn parse_denial(line: &str) -> Option<Denial> {
    let idx = line.rfind("Sandbox: ")?;
    let rest = &line[idx + "Sandbox: ".len()..];
    let deny = rest.find(") deny(")?;
    let lparen = rest[..deny].rfind('(')?;
    let pid: i32 = rest[lparen + 1..deny].parse().ok()?;
    let after = rest[deny + 1..].trim_start();
    let after = after.strip_prefix("deny(")?;
    let rp = after.find(')')?;
    let tail = after[rp + 1..].trim_start();
    let mut it = tail.splitn(2, char::is_whitespace);
    let op = it.next()?.trim().to_string();
    if op.is_empty() {
        return None;
    }
    let target = it.next().unwrap_or("").trim().to_string();
    Some(Denial { pid, op, target })
}

pub fn parse_denials(
    lines: &[String],
    pids: &std::collections::HashSet<i32>,
) -> Vec<Denial> {
    let mut out = Vec::new();
    for l in lines {
        if let Some(d) = parse_denial(l) {
            if pids.contains(&d.pid) {
                out.push(d);
            }
        }
    }
    out
}

#[cfg(target_os = "macos")]
pub struct MacDenyTrace {
    log: std::process::Child,
    lines: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    reader: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "macos")]
impl MacDenyTrace {
    /// Start `log stream` for Seatbelt violations. Sleeps briefly so the
    /// stream attaches before the payload starts.
    pub fn start() -> Result<Self, String> {
        use std::process::{Command, Stdio};
        let mut c = Command::new("/usr/bin/log");
        c.args([
            "stream",
            "--info",
            "--debug",
            "--style",
            "compact",
            "--predicate",
            // `subsystem == "com.apple.sandbox.reporting"` is not reliably
            // indexed in the unified log; match the message text and filter by
            // payload PID afterwards.
            r#"eventMessage CONTAINS "Sandbox:""#,
        ]);
        c.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = c
            .spawn()
            .map_err(|e| format!("starting /usr/bin/log stream: {e}"))?;
        let out = child.stdout.take().ok_or("log stream: no stdout")?;
        let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let lines2 = lines.clone();
        let reader = std::thread::spawn(move || {
            use std::io::BufRead;
            let r = std::io::BufReader::new(out);
            for line in r.lines() {
                match line {
                    Ok(l) => {
                        if l.contains("Sandbox: ") {
                            lines2.lock().unwrap().push(l);
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        std::thread::sleep(std::time::Duration::from_millis(500));
        Ok(Self {
            log: child,
            lines,
            reader: Some(reader),
        })
    }

    /// Let the kernel flush its violation report, stop `log stream`, return
    /// every captured line.
    pub fn stop(mut self) -> Vec<String> {
        std::thread::sleep(std::time::Duration::from_millis(400));
        let _ = self.log.kill();
        let _ = self.log.wait();
        if let Some(h) = self.reader.take() {
            let _ = h.join();
        }
        let v = self.lines.lock().unwrap().clone();
        v
    }
}

/// Samples the payload's process group (the payload runs in its own pgrp on
/// macOS) so log lines from unrelated host apps can be filtered out.
#[cfg(target_os = "macos")]
pub struct PidSampler {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pids: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<i32>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "macos")]
impl PidSampler {
    pub fn start(root_pid: i32) -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};
        let stop = Arc::new(AtomicBool::new(false));
        let pids = Arc::new(Mutex::new(std::collections::HashSet::new()));
        pids.lock().unwrap().insert(root_pid);
        let (stop2, pids2) = (stop.clone(), pids.clone());
        let handle = std::thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                if let Ok(out) = std::process::Command::new("/bin/ps")
                    .args(["-axo", "pid=,pgid="])
                    .output()
                {
                    let txt = String::from_utf8_lossy(&out.stdout);
                    let mut set = pids2.lock().unwrap();
                    for line in txt.lines() {
                        let mut it = line.split_whitespace();
                        if let (Some(pid), Some(pgid)) = (it.next(), it.next()) {
                            if let (Ok(pid), Ok(pgid)) =
                                (pid.parse::<i32>(), pgid.parse::<i32>())
                            {
                                if pgid == root_pid {
                                    set.insert(pid);
                                }
                            }
                        }
                    }
                }
                // Short-lived grandchildren (e.g. `cat`) only exist for a few
                // ms; sample fast enough to catch most of them.
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        });
        Self {
            stop,
            pids,
            handle: Some(handle),
        }
    }

    pub fn stop(mut self) -> std::collections::HashSet<i32> {
        self.stop
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let v = self.pids.lock().unwrap().clone();
        v
    }
}

// ---- private-HOME shadow detection (macOS private HOME) --------------------

/// Snapshot the real entries (symlinks skipped) inside a private HOME.
pub fn snapshot_home(home: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    fn walk(base: &Path, dir: &Path, depth: usize, out: &mut BTreeSet<String>) {
        if depth > 6 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if md.file_type().is_symlink() {
                continue;
            }
            let name = e.file_name().to_string_lossy().to_string();
            if name.contains(".boxpi-local") {
                continue;
            }
            if let Ok(rel) = p.strip_prefix(base) {
                out.insert(rel.to_string_lossy().replace('\\', "/"));
            }
            if md.is_dir() {
                walk(base, &p, depth + 1, out);
            }
        }
    }
    walk(home, home, 0, &mut out);
    out
}

fn is_container_rel(rel: &str) -> bool {
    matches!(
        rel,
        ".cache"
            | ".config"
            | ".local"
            | ".local/share"
            | ".local/state"
            | ".local/bin"
            | ".local/run"
            | "Library"
            | "Library/Caches"
            | "Library/Application Support"
            | "Library/Preferences"
            | "Desktop"
            | "Documents"
            | "Downloads"
            | "projects"
    )
}

/// New private-HOME entries from this run whose host counterpart exists. These
/// are paths where the app silently used an empty private copy because the host
/// path was neither masked (intentionally hidden) nor granted.
pub fn shadows_after(
    host_home: &Path,
    before: &BTreeSet<String>,
    after: &BTreeSet<String>,
    spec: &Spec,
) -> Vec<Shadow> {
    let mut cands: Vec<Shadow> = Vec::new();
    for rel in after.difference(before) {
        if is_container_rel(rel) || rel.starts_with(".local/state/boxpi") {
            continue;
        }
        let host_p = host_home.join(rel);
        if std::fs::symlink_metadata(&host_p).is_err() {
            continue;
        }
        let hit = mask_hit(spec, &host_p);
        cands.push(Shadow {
            rel: rel.clone(),
            masked: hit.is_some(),
            hard_secret: hit.map(|h| h.kind == MaskKind::Read && h.hard).unwrap_or(false),
        });
    }
    cands.sort_by(|a, b| {
        a.rel
            .matches('/')
            .count()
            .cmp(&b.rel.matches('/').count())
            .then(a.rel.cmp(&b.rel))
    });
    let mut kept: Vec<Shadow> = Vec::new();
    for s in cands {
        let nested = kept.iter().any(|k| s.rel.starts_with(&format!("{}/", k.rel)));
        if !nested {
            kept.push(s);
        }
    }
    kept
}

// ---- report printing --------------------------------------------------------

fn fmt_ops(ops: &BTreeMap<String, usize>) -> String {
    ops.iter()
        .map(|(op, n)| format!("{op} x{n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn print_map(title: &str, m: &BTreeMap<String, BTreeMap<String, usize>>) {
    if m.is_empty() {
        return;
    }
    println!("{title}");
    for (p, ops) in m {
        println!("  {p}  ({})", fmt_ops(ops));
    }
}

fn top_n_profile(m: &BTreeMap<String, usize>, n: usize) -> Vec<(&String, &usize)> {
    let mut v: Vec<(&String, &usize)> = m.iter().collect();
    v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    v.truncate(n);
    v
}

pub fn print_report(r: &Report, app_name: &str, profile: &str, exit_code: i32) {
    println!(
        "boxpi learn: app={app_name} profile={profile} exit={exit_code} denials={} pids={}",
        r.denials_seen, r.pids_seen
    );
    let has_toml = !r.rw.is_empty() || !r.ro.is_empty() || !r.mach.is_empty();
    if has_toml {
        println!("# --- suggested compatibility patch (review before merging) ---");
        println!("# ~/.config/boxpi/apps/{app_name}.toml");
        println!("profile = \"{profile}\"");
        if !r.rw.is_empty() {
            println!("rw = [");
            for (p, ops) in &r.rw {
                println!("  \"{p}\",  # {}", fmt_ops(ops));
            }
            println!("]");
        }
        if !r.ro.is_empty() {
            println!("ro = [");
            for (p, ops) in &r.ro {
                println!("  \"{p}\",  # {}", fmt_ops(ops));
            }
            println!("]");
        }
        if !r.mach.is_empty() {
            println!("# macOS mach-lookup services (add-only; hard-denied services never appear here)");
            println!("mach = [");
            for (s, n) in &r.mach {
                println!("  \"{s}\",  # denied x{n}");
            }
            println!("]");
        }
        println!("# learn never edits profiles or app files; copy what you reviewed.");
    }
    if !r.narrow.is_empty() {
        println!("# masked files the app tried to read (non-hard): `narrow` is");
        println!("# app-scoped unmasking and requires a real `reason`; review each:");
        for (p, ops) in &r.narrow {
            println!("#   narrow = [\"{p}\"]  # {}", fmt_ops(ops));
        }
    }
    print_map("# hard-secret masks the app tried to read (never unmaskable):", &r.masked_hard);
    print_map("# masked/protected paths the app tried to read (not a grant):", &r.masked_reads);
    print_map("# writes denied by a mask or the exec surface (masks win over grants):", &r.masked_writes);
    if !r.backend_gaps.is_empty() {
        println!("# not expressible as an apps/*.toml field (backend / profile gap):");
        let mut v: Vec<_> = r.backend_gaps.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        for ((op, target), n) in v.iter().take(12) {
            let hint = if op.starts_with("file-ioctl") {
                "  <- ioctl/tty operation, e.g. terminal raw mode; a backend rule, not app config"
            } else {
                ""
            };
            println!("#   {op} {target} x{n}{hint}");
        }
    }
    if !r.profile_level.is_empty() {
        println!("# profile-level capabilities (not per-app patch fields):");
        for (k, n) in top_n_profile(&r.profile_level, 15) {
            println!("#   {k} x{n}");
        }
        let hidden = r.profile_level.len().saturating_sub(15);
        if hidden > 0 {
            println!("#   (+{hidden} more)");
        }
    }
    if !r.outside_home.is_empty() {
        println!("# denied filesystem access outside $HOME (learn refuses to propose system/temp grants):");
        let mut v: Vec<_> = r.outside_home.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        for ((op, target), n) in v.iter().take(15) {
            println!("#   {op} {target} x{n}");
        }
    }
    if !r.upper_writes.is_empty() {
        println!("# writes that landed in the overlay upper (host-invisible; add rw or");
        println!("# passthrough if they must be shared with the host):");
        for (k, n) in &r.upper_writes {
            println!("#   ~/{k} ({n} file(s))");
        }
    }
    if !r.shadows.is_empty() {
        println!("# private-HOME entries created this run that shadow an existing host path:");
        for s in &r.shadows {
            let hint = if s.hard_secret {
                "masked hard secret; never unmaskable (keep the private copy)"
            } else if s.masked {
                "host path is masked by policy (private copy is expected)"
            } else {
                "exists on the host; add to rw (share writes) or ro (read-only view) if the app needs host data"
            };
            println!("#   ~/{}  ({hint})", s.rel);
        }
    }
    if !has_toml
        && r.narrow.is_empty()
        && r.masked_hard.is_empty()
        && r.mach.is_empty()
        && r.masked_reads.is_empty()
        && r.masked_writes.is_empty()
        && r.backend_gaps.is_empty()
        && r.profile_level.is_empty()
        && r.outside_home.is_empty()
        && r.upper_writes.is_empty()
        && r.shadows.is_empty()
    {
        println!("# no actionable denials or shadows captured for this run.");
    }
}

// ---- tests ------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{HomeMode, Net};

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "boxpi-learn-test-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn spec_for(host_home: &Path) -> Spec {
        let mut spec = Spec {
            profile: "agent".into(),
            key: "agent:learn".into(),
            home: HomeMode::DirPersist,
            display: crate::policy::Display::Off,
            dbus: crate::policy::Dbus::Off,
            audio: crate::policy::Audio::Off,
            input: crate::policy::Input::Off,
            net: Net::Host,
            seccomp: crate::policy::SeccompMode::Strict,
            cache: crate::policy::CacheMode::Private,
            userns: crate::policy::UsernsMode::Deny,
            devices: vec![],
            mask_read_dirs: vec![],
            mask_read_files: vec![],
            mask_exec_dirs: vec![],
            mask_exec_files: vec![],
            mask_exec_bins: vec![],
            passthrough: vec![],
            ro: vec![],
            shared_caches: vec![],
            narrow: vec![],
            narrow_rebind: vec![],
            mach: vec![],
            mach_prefixes: vec![],
            pty: false,
            env_extra: vec![],
            rw: vec![],
            auto_rw: vec![],
            host_home: host_home.to_path_buf(),
            uid: unsafe { libc::getuid() },
            mem_max: 0,
            tasks_max: 0,
            cpu_quota: 0,
            cpu_time: 0,
            tmpfs_size: 0,
            fsize: 0,
            nofile: 0,
            command: vec![],
            cwd: host_home.to_path_buf(),
        };
        spec.mask_read_dirs = vec![host_home.join(".ssh"), host_home.join(".config/opencode")];
        spec.mask_read_files = vec![host_home.join(".config/opencode/opencode.json")];
        spec
    }

    #[test]
    fn parses_sandbox_violation_lines() {
        let line = "2026-12-15 16:34:47.822 E  kernel[0:38cb6] [com.apple.sandbox.reporting:violation] Sandbox: sh(25550) deny(1) file-write-data /tmp/x";
        let d = parse_denial(line).expect("parsed");
        assert_eq!(d.pid, 25550);
        assert_eq!(d.op, "file-write-data");
        assert_eq!(d.target, "/tmp/x");

        let dup = "2026-12-15 16:34:47.822 E  kernel[0:38cb6] [com.apple.sandbox.reporting:violation] 12 duplicate reports for Sandbox: node(4242) deny(1) mach-lookup com.apple.foo";
        let d = parse_denial(dup).expect("parsed duplicate line");
        assert_eq!(d.pid, 4242);
        assert_eq!(d.op, "mach-lookup");
        assert_eq!(d.target, "com.apple.foo");
        assert!(parse_denial("Filtering the log data using ...").is_none());
    }

    #[test]
    fn mach_lookup_becomes_a_mach_field_suggestion() {
        let d = scratch("mach");
        let home = d.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let spec = spec_for(&home);
        let denials = vec![
            Denial {
                pid: 1,
                op: "mach-lookup".into(),
                target: "com.apple.CoreSimulator.CoreSimulatorService".into(),
            },
            Denial { pid: 1, op: "mach-lookup".into(), target: "com.apple.pasteboard.1".into() },
            Denial { pid: 1, op: "mach-register".into(), target: "com.apple.dt.foo".into() },
        ];
        let r = analyze(&spec, &denials);
        assert!(r.mach.contains_key("com.apple.CoreSimulator.CoreSimulatorService"), "{:?}", r.mach);
        assert!(!r.mach.contains_key("com.apple.pasteboard.1"));
        assert!(r.profile_level.keys().any(|k| k.contains("com.apple.pasteboard.1")));
        assert!(r.profile_level.keys().any(|k| k.starts_with("mach-register")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn write_denial_suggests_nearest_existing_home_dir() {
        let d = scratch("rw");
        let home = d.join("home");
        let data = home.join(".local/share/opencode-console");
        std::fs::create_dir_all(&data).unwrap();
        let spec = spec_for(&home);
        let denials = vec![Denial {
            pid: 1,
            op: "file-write-mode".into(),
            target: data.join("credential.json.tmp").display().to_string(),
        }];
        let r = analyze(&spec, &denials);
        let key = "~/.local/share/opencode-console".to_string();
        assert!(r.rw.contains_key(&key), "rw suggestions: {:?}", r.rw);
        assert_eq!(
            r.rw[&key].get("file-write-mode").copied(),
            Some(1)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ioctl_denial_is_a_backend_gap_not_a_grant() {
        let d = scratch("ioctl");
        let home = d.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let spec = spec_for(&home);
        let denials = vec![Denial {
            pid: 1,
            op: "file-ioctl".into(),
            target: "/dev/ttys006".into(),
        }];
        let r = analyze(&spec, &denials);
        assert!(r.rw.is_empty());
        assert_eq!(
            r.backend_gaps
                .get(&("file-ioctl".into(), "/dev/ttys006".into()))
                .copied(),
            Some(1)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn masked_reads_classify_hard_vs_narrow_candidate() {
        let d = scratch("reads");
        let home = d.join("home");
        std::fs::create_dir_all(home.join(".config/opencode")).unwrap();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        let oc = home.join(".config/opencode/opencode.json");
        std::fs::write(&oc, b"{}").unwrap();
        let ssh = home.join(".ssh/id_rsa");
        std::fs::write(&ssh, b"x").unwrap();
        let spec = spec_for(&home);
        let denials = vec![
            Denial { pid: 1, op: "file-read-data".into(), target: oc.display().to_string() },
            Denial { pid: 1, op: "file-read-data".into(), target: ssh.display().to_string() },
        ];
        let r = analyze(&spec, &denials);
        assert!(r.narrow.contains_key("~/.config/opencode/opencode.json"));
        assert!(r.masked_hard.contains_key("~/.ssh/id_rsa"));
        assert!(r.rw.is_empty() && r.ro.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn writes_outside_home_are_never_proposed() {
        let d = scratch("outside");
        let home = d.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let spec = spec_for(&home);
        let denials = vec![Denial {
            pid: 1,
            op: "file-write-create".into(),
            target: "/etc/learn-test".into(),
        }];
        let r = analyze(&spec, &denials);
        assert!(r.rw.is_empty());
        assert_eq!(
            r.outside_home
                .get(&("file-write-create".into(), "/etc/learn-test".into()))
                .copied(),
            Some(1)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn shadow_snapshot_flags_existing_host_paths_only() {
        let d = scratch("shadow");
        let home = d.join("home");
        let host = d.join("host");
        std::fs::create_dir_all(home.join(".local/share")).unwrap();
        std::fs::create_dir_all(host.join(".local/share/opencode-console")).unwrap();
        std::fs::create_dir_all(host.join(".cache/opencode-console")).unwrap();
        let spec = spec_for(&host);
        let before = snapshot_home(&home);
        std::fs::create_dir_all(home.join(".local/share/opencode-console")).unwrap();
        std::fs::create_dir_all(home.join(".local/share/brand-new")).unwrap();
        std::fs::create_dir_all(home.join(".cache/opencode-console")).unwrap();
        let after = snapshot_home(&home);
        let shadows = shadows_after(&host, &before, &after, &spec);
        let rels: Vec<&str> = shadows.iter().map(|s| s.rel.as_str()).collect();
        assert!(rels.contains(&".local/share/opencode-console"), "{rels:?}");
        assert!(rels.contains(&".cache/opencode-console"), "{rels:?}");
        // a path that does not exist on the host is the app's own private state
        assert!(!rels.iter().any(|x| x.contains("brand-new")), "{rels:?}");
        // container directory itself is never reported
        assert!(!rels.contains(&".local/share"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
