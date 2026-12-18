//! macOS Seatbelt backend: policy -> SBPL profile + `sandbox-exec` argv.
//!
//! macOS has no overlayfs and no mount/pid/net namespaces, so the mapping is
//! deliberately fail-closed (docs/boundary.md §6.5, §12):
//!
//!   * `(deny default)`, then `(allow file-read*)` with explicit
//!     `(deny file-read*)` rules for the secret masks.
//!   * `(deny file-write*)` globally; only temp/home/passthrough/rw/narrow
//!     paths are allowed back with subpath/literal filters. Masks are appended
//!     again after the grants, so a broad `rw` can never unmask a path.
//!   * `overlay-persist` maps to `dir-persist` (a private HOME under the
//!     key's state directory). It never falls back to a writable real `$HOME`.
//!     `overlay-ephemeral` uses a fresh private HOME wiped at launch.
//!   * Wayland/X11 and seccomp/userns/cgroup limits are Linux-only. On macOS
//!     `display != none` maps to a WindowServer mach lookup (pasteboard still
//!     denied); GPU grants add IOKit open plus MTLCompilerService. Anything
//!     else prints a note and grants nothing.
//!   * SBPL is last-match-wins, which is why rule order matters here.

use std::ffi::OsString;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use crate::backend::{Backend, Compiled, Runtime};
use crate::envs;
use crate::policy::{
    Audio, Dbus, Device, Display, HomeMode, Input, Net, SeccompMode, Spec, UsernsMode,
};
use crate::state::{state_root, KeyDirs};

pub struct SeatbeltBackend;

impl Backend for SeatbeltBackend {
    fn name(&self) -> &'static str {
        "seatbelt"
    }
    fn compile(&self, spec: &Spec, dirs: &KeyDirs, rt: &Runtime) -> Result<Compiled, String> {
        compile(spec, dirs, rt)
    }
}

fn canonical(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Per-user Darwin temp dir (`confstr(_CS_DARWIN_USER_TEMP_DIR)`); Foundation
/// and system tools ignore `$TMPDIR` and use this path directly.
#[cfg(target_os = "macos")]
fn darwin_user_temp_dir() -> Option<PathBuf> {
    let mut buf = [0u8; libc::PATH_MAX as usize];
    let n = unsafe {
        libc::confstr(65537, buf.as_mut_ptr() as *mut libc::c_char, buf.len())
    };
    if n == 0 || n > buf.len() {
        return None;
    }
    let s = std::str::from_utf8(&buf[..n - 1]).ok()?;
    Some(PathBuf::from(s))
}

/// Terminal device paths inherited through the launcher's stdio (0/1/2).
/// `ttyname_r` returns the `/dev/ttysNNN`-style path the app's stdin/stdout
/// actually points at; `/dev/tty` is a separate open path and is handled
/// separately in `emit_tty_ioctl_rules`.
#[cfg(target_os = "macos")]
fn stdio_tty_devices() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for fd in 0..=2 {
        let mut buf = [0u8; libc::PATH_MAX as usize];
        let rc = unsafe {
            libc::ttyname_r(fd, buf.as_mut_ptr() as *mut libc::c_char, buf.len())
        };
        if rc != 0 {
            continue;
        }
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        if let Ok(s) = std::str::from_utf8(&buf[..len]) {
            if !s.is_empty() {
                out.push(PathBuf::from(s));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Terminal ioctl grant. `tcsetattr`/`tcgetattr`/`TIOCGWINSZ` (node's
/// `stdin.setRawMode`, readline, ncurses) are governed by the `file-ioctl`
/// operation, which `(deny default)` blocks even though `/dev/tty` is
/// writable -- TUI apps die with `setRawMode EPERM`. Grant `file-ioctl` only
/// on the launch session's own terminal devices, never on all of `/dev`.
/// `/dev/tty` covers apps that open the controlling terminal by path; the
/// inherited tty device covers ioctl on the already-open stdin/stdout fd.
fn emit_tty_ioctl_rules(dst: &mut String, ttys: &[PathBuf]) {
    rule(dst, "allow file-ioctl", "literal", Path::new("/dev/tty"));
    for dev in ttys {
        rule(dst, "allow file-ioctl", "literal", dev);
    }
}

fn sbpl_str(p: &Path) -> String {
    let s = p.to_string_lossy();
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn filter_for(p: &Path) -> &'static str {
    if p.is_dir() {
        "subpath"
    } else {
        "literal"
    }
}

/// Append `(<action> (<filter> "<path>"))`. SBPL is last-match-wins.
fn rule(dst: &mut String, action: &str, filt: &str, p: &Path) {
    dst.push('(');
    dst.push_str(action);
    dst.push_str(" (");
    dst.push_str(filt);
    dst.push(' ');
    dst.push_str(&sbpl_str(p));
    dst.push_str("))\n");
}

fn rule_name(dst: &mut String, action: &str, service: &str) {
    rule_name_filter(dst, &format!("{action} mach-lookup"), "global-name", service);
}

fn rule_name_filter(dst: &mut String, op: &str, filt: &str, name: &str) {
    dst.push('(');
    dst.push_str(op);
    dst.push_str(" (");
    dst.push_str(filt);
    dst.push_str(" \"");
    dst.push_str(name);
    dst.push_str("\"))\n");
}

fn mkdir_700(p: &Path) -> Result<(), String> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .map_err(|e| format!("{}: {e}", p.display()))
}

/// Wipe + recreate a directory under the key's state root (used for the
/// ephemeral HOME, private TMPDIR and XDG_RUNTIME_DIR). Never touches paths
/// outside boxpi's own state directory.
fn reset_dir(p: &Path, dirs: &KeyDirs) -> Result<(), String> {
    // Defensive: only ever delete under dirs.root.
    if !p.starts_with(&dirs.root) {
        return Err(format!(
            "refusing to reset {} outside the key state dir {}",
            p.display(),
            dirs.root.display()
        ));
    }
    match std::fs::symlink_metadata(p) {
        Ok(md) if md.is_dir() => {
            std::fs::remove_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
        }
        Ok(_) => {
            std::fs::remove_file(p).map_err(|e| format!("{}: {e}", p.display()))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", p.display())),
    }
    mkdir_700(p)
}

/// Move a pre-existing entry inside the private HOME out of the way before a
/// passthrough/rw symlink takes its place (keeps container-local data instead
/// of deleting it; the backup stays inside the key's private HOME).
fn backup_existing(p: &Path) -> Result<(), String> {
    let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("entry");
    for i in 0..1000 {
        let cand = p.with_file_name(if i == 0 {
            format!("{name}.boxpi-local")
        } else {
            format!("{name}.boxpi-local-{i}")
        });
        if std::fs::symlink_metadata(&cand).is_err() {
            std::fs::rename(p, &cand).map_err(|e| format!("{}: {e}", p.display()))?;
            return Ok(());
        }
    }
    Err(format!("{}: too many local backups", p.display()))
}

/// Create parent directories for `target` inside `home` without ever following
/// a symlink (returns false if an ancestor is a symlink, in which case the
/// caller should skip creating the entry).
fn ensure_private_parents(home: &Path, target: &Path) -> Result<bool, String> {
    let rel = match target.strip_prefix(home) {
        Ok(r) => r,
        Err(_) => return Ok(false),
    };
    let comps: Vec<_> = rel.components().collect();
    if comps.is_empty() {
        return Ok(true);
    }
    let mut cur = home.to_path_buf();
    for comp in comps.iter().take(comps.len().saturating_sub(1)) {
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(md) if md.file_type().is_symlink() => return Ok(false),
            Ok(md) if md.is_dir() => {}
            Ok(_) => {
                backup_existing(&cur)?;
                mkdir_700(&cur)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => mkdir_700(&cur)?,
            Err(e) => return Err(format!("{}: {e}", cur.display())),
        }
    }
    Ok(true)
}

/// Read-only view of host home toolchain/config paths in the private HOME.
/// On Linux the overlay exposes these at `$HOME/...`; macOS cannot overlay, so
/// symlink them (writes still fail unless an explicit grant allows the host
/// target). Existing private entries are never clobbered.
const HOME_READONLY_LINKS: &[&str] = &[
    ".rustup",
    ".cargo/bin",
    ".cargo/config.toml",
    ".cargo/config",
    ".cargo/env",
    ".gitconfig",
    ".config/git/config",
    ".nvm",
    ".pyenv",
    ".rbenv",
    ".asdf",
    ".volta",
    ".sdkman",
    ".ghcup",
    ".deno",
    ".dotnet",
    ".bun/install/global",
    ".local/share/uv",
    ".local/share/zinit",
    ".bashrc",
    ".bash_profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".profile",
];

fn link_readonly_view(home: &Path, host_home: &Path) -> Result<(), String> {
    for rel in HOME_READONLY_LINKS {
        let src = host_home.join(rel);
        if !src.exists() {
            continue;
        }
        let dest = home.join(rel);
        if !ensure_private_parents(home, &dest)? {
            continue;
        }
        match std::fs::symlink_metadata(&dest) {
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", dest.display())),
        }
        std::os::unix::fs::symlink(&src, &dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    }
    Ok(())
}

/// In a private HOME (macOS dir-persist / ephemeral), a policy path like
/// `~/.pi` refers to the *host* path, but the app resolves `$HOME/.pi` under
/// the sandbox's private HOME. Mirror every explicit grant that lives under the
/// real `$HOME` back into the private HOME with a symlink, matching the Linux
/// overlay/dir-persist behaviour where `$HOME/.pi` is the real shared path.
fn link_grants_into_home(home: &Path, host_home: &Path, grants: &[PathBuf]) -> Result<(), String> {
    for g in grants {
        let g = canonical(g);
        let rel = match g.strip_prefix(host_home) {
            Ok(r) if !r.as_os_str().is_empty() => r.to_path_buf(),
            _ => continue,
        };
        let dest = home.join(&rel);
        let comps: Vec<_> = rel.components().collect();
        let mut cur = home.to_path_buf();
        let mut through_symlink = false;
        for comp in comps.iter().take(comps.len().saturating_sub(1)) {
            cur.push(comp.as_os_str());
            match std::fs::symlink_metadata(&cur) {
                Ok(md) if md.file_type().is_symlink() => {
                    // A broader grant already mapped this prefix; the nested
                    // grant is reachable through it.
                    through_symlink = true;
                    break;
                }
                Ok(md) if md.is_dir() => {}
                Ok(_) => {
                    backup_existing(&cur)?;
                    mkdir_700(&cur)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => mkdir_700(&cur)?,
                Err(e) => return Err(format!("{}: {e}", cur.display())),
            }
        }
        if through_symlink {
            continue;
        }
        match std::fs::symlink_metadata(&dest) {
            Ok(md) if md.file_type().is_symlink() => {
                if std::fs::read_link(&dest).map(|t| t == g).unwrap_or(false) {
                    continue;
                }
                std::fs::remove_file(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
            }
            Ok(md) if md.is_dir() => {
                let empty = std::fs::read_dir(&dest)
                    .map(|mut it| it.next().is_none())
                    .unwrap_or(false);
                if empty {
                    std::fs::remove_dir(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
                } else {
                    backup_existing(&dest)?;
                }
            }
            Ok(_) => backup_existing(&dest)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", dest.display())),
        }
        std::os::unix::fs::symlink(&g, &dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    }
    Ok(())
}

/// Secret masks: deny read *and* write. On Linux the content is blanked via a
/// stub/tmpfs; Seatbelt can only deny, so access fails with EPERM instead of
/// returning 0 bytes (boundary.md §6.5).
fn mirror_in_private(host_home: &Path, private_home: Option<&Path>, p: &Path) -> Option<PathBuf> {
    let home = private_home?;
    let rel = p.strip_prefix(host_home).ok()?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    Some(home.join(rel))
}

fn append_secret_masks(p: &mut String, spec: &Spec, _host_home: &Path) {
    // Secrets are denied at their *host* paths only. A private HOME is a fresh
    // sandbox-owned tree: denying the same relative path there would stop an
    // app from creating its own (sandbox-local) profile/cache inside
    // `$HOME/Library/...`, which is safe and is how macOS apps work. Any
    // symlink from the private HOME to a host secret still resolves to the host
    // path and is denied by the rule below.
    for d in &spec.mask_read_dirs {
        let d = canonical(d);
        rule(p, "deny file-read*", "subpath", &d);
        rule(p, "deny file-write*", "subpath", &d);
    }
    for f in &spec.mask_read_files {
        let f = canonical(f);
        rule(p, "deny file-read*", "literal", &f);
        rule(p, "deny file-write*", "literal", &f);
    }
}

/// Exec surface: readable, writes denied (Linux: tmp-overlay or ro-bind EROFS).
fn append_exec_masks(p: &mut String, spec: &Spec, host_home: &Path, private_home: Option<&Path>) {
    for d in &spec.mask_exec_dirs {
        let d = canonical(d);
        rule(p, "deny file-write*", "subpath", &d);
        if let Some(m) = mirror_in_private(host_home, private_home, &d) {
            rule(p, "deny file-write*", "subpath", &m);
        }
    }
    for f in &spec.mask_exec_files {
        let f = canonical(f);
        rule(p, "deny file-write*", "literal", &f);
        if let Some(m) = mirror_in_private(host_home, private_home, &f) {
            rule(p, "deny file-write*", "literal", &m);
        }
    }
    for b in &spec.mask_exec_bins {
        let b = canonical(b);
        rule(p, "deny process-exec*", "literal", &b);
        rule(p, "deny file-read*", "literal", &b);
    }
}

/// (path, is_dir): container sockets are files; their parent runtime dirs are
/// subpaths. Both are denied for read and write.
fn container_denies(spec: &Spec) -> Vec<(PathBuf, bool)> {
    let home = canonical(&spec.host_home);
    let mut v: Vec<(PathBuf, bool)> = vec![
        ("/var/run/docker.sock".into(), false),
        ("/run/docker.sock".into(), false),
        ("/run/podman/podman.sock".into(), false),
        ("/run/docker".into(), true),
        ("/run/podman".into(), true),
    ];
    for (rel, dir) in [
        (".docker/run", true),
        (".docker/desktop", true),
        (".orbstack/run", true),
        (".docker/run/docker.sock", false),
        (".docker/desktop/docker.sock", false),
        (".orbstack/run/docker.sock", false),
        (".colima/default/docker.sock", false),
        (".lima/default/sock/docker.sock", false),
        ("Library/Containers/com.docker.docker/Data", true),
    ] {
        v.push((home.join(rel), dir));
    }
    v
}

pub fn compile(spec: &Spec, dirs: &KeyDirs, rt: &Runtime) -> Result<Compiled, String> {
    let mut notes: Vec<String> = Vec::new();
    let host_home = canonical(&spec.host_home);
    let state = canonical(&state_root());

    // ---- home mapping (macOS has no overlayfs) ----------------------------
    let (home_label, home_env, home_writable): (&str, PathBuf, bool) = match spec.home {
        HomeMode::Ro => ("ro", host_home.clone(), false),
        HomeMode::DirPersist => {
            mkdir_700(&dirs.apphome)?;
            ("dir-persist", canonical(&dirs.apphome), true)
        }
        HomeMode::OverlayPersist => {
            mkdir_700(&dirs.apphome)?;
            notes.push(
                "degraded: macOS has no overlayfs -> home=overlay-persist mapped to dir-persist \
                 (private HOME under ~/.local/state/boxpi/<key>/home; the real $HOME stays read-only)"
                    .to_string(),
            );
            ("dir-persist", canonical(&dirs.apphome), true)
        }
        HomeMode::OverlayEphemeral => {
            let eph = dirs.root.join("ephemeral-home");
            reset_dir(&eph, dirs)?;
            notes.push(
                "degraded: macOS has no overlayfs -> home=overlay-ephemeral mapped to a fresh \
                 private HOME (wiped at launch; nothing is persisted)"
                    .to_string(),
            );
            ("ephemeral-home", canonical(&eph), true)
        }
    };

    // Explicit host-home grants (passthrough / rw / narrow) must be visible at
    // the same relative path under the private HOME, otherwise `$HOME/.pi`
    // points at an empty private directory on macOS while Linux sees the real
    // path. This creates symlinks only inside the private HOME and only for
    // paths the policy already granted.
    if home_writable {
        link_readonly_view(&home_env, &host_home)?;
        let mut grants: Vec<PathBuf> = Vec::new();
        grants.extend(spec.passthrough.iter().cloned());
        grants.extend(spec.ro.iter().cloned());
        grants.extend(spec.shared_caches.iter().cloned());
        grants.extend(spec.rw.iter().cloned());
        grants.extend(spec.narrow.iter().cloned());
        // Broader grants must be mapped before nested ones so the nested path
        // is reached through the parent symlink instead of creating a shadow
        // directory that then gets backed up.
        grants.sort_by_key(|p| p.components().count());
        grants.dedup();
        link_grants_into_home(&home_env, &host_home, &grants)?;
    }
    let private_mask_home = if home_writable {
        Some(home_env.as_path())
    } else {
        None
    };

    // Private scratch dirs. Linux uses a fresh tmpfs for /tmp; macOS cannot
    // mount one, so TMPDIR points into the key's state dir and host /tmp stays
    // unwritable.
    let tmp = dirs.root.join("tmp");
    reset_dir(&tmp, dirs)?;
    let run = dirs.root.join("run");
    reset_dir(&run, dirs)?;
    let tmp = canonical(&tmp);
    let run = canonical(&run);
    let key_root = canonical(&dirs.root);
    let mut cleanup: Vec<PathBuf> = vec![tmp.clone(), run.clone()];
    if spec.home == HomeMode::OverlayEphemeral {
        cleanup.push(canonical(&dirs.root.join("ephemeral-home")));
    }

    // ---- notes / degradation visibility -----------------------------------
    if spec.seccomp != SeccompMode::Off || spec.userns == UsernsMode::Allow {
        notes.push(
            "macOS backend: seccomp and userns are Linux-only; the Seatbelt profile is deny-default \
             instead of a syscall filter / user namespace"
                .to_string(),
        );
    }
    let gpu_granted = spec.devices.iter().any(|d| {
        matches!(d, Device::Gpu | Device::GpuRender | Device::Nvidia)
    });
    if gpu_granted {
        notes.push(
            "macOS GPU: IOKit device access + com.apple.MTLCompilerService (Metal shader compiler) \
             granted; compute and offscreen render use the platform Metal path"
                .to_string(),
        );
    }
    if spec.display != Display::Off {
        notes.push(format!(
            "display={} maps to a macOS WindowServer connection (no Wayland/X11); clipboard/\
             pasteboard stays denied and desktop screen capture still requires TCC Screen Recording",
            spec.display.label()
        ));
    }
    {
        let mut enforced: Vec<String> = vec!["RLIMIT_CORE=0".into()];
        if spec.fsize > 0 {
            enforced.push(format!("RLIMIT_FSIZE={}M", spec.fsize / 1024 / 1024));
        }
        if spec.nofile > 0 {
            enforced.push(format!("RLIMIT_NOFILE={}", spec.nofile));
        }
        if spec.cpu_time > 0 {
            enforced.push(format!("RLIMIT_CPU={}s per process", spec.cpu_time));
        }
        #[cfg(target_os = "macos")]
        if spec.tasks_max > 0 {
            let base = crate::policy::macos_user_process_count();
            let nproc = crate::policy::macos_nproc_limit(spec);
            enforced.push(format!(
                "RLIMIT_NPROC={} ({base} host user processes + tasks_max {}, per-UID)",
                nproc, spec.tasks_max
            ));
        }
        if spec.mem_max > 0 {
            enforced.push(format!(
                "mem_max={}M (sampled parent watchdog on descendant RSS; RLIMIT_AS/DATA EINVAL on this macOS)",
                spec.mem_max / 1024 / 1024
            ));
        }
        if spec.tmpfs_size > 0 {
            enforced.push(format!(
                "tmpfs_size={}M (sampled watchdog on private tmp{} ; no filesystem quota)",
                spec.tmpfs_size / 1024 / 1024,
                if spec.home == HomeMode::OverlayEphemeral {
                    " + ephemeral HOME"
                } else {
                    ""
                }
            ));
        }
        let mut missing: Vec<String> = Vec::new();
        if spec.cpu_quota > 0 {
            missing.push(format!("cpu_quota={}% (systemd-only)", spec.cpu_quota));
        }
        if missing.is_empty() {
            notes.push(format!("macOS resource limits: {}", enforced.join(", ")));
        } else {
            notes.push(format!(
                "macOS resource limits: {}; NOT enforced: {}",
                enforced.join(", "),
                missing.join(", ")
            ));
        }
    }

    let program_name = spec
        .command
        .first()
        .and_then(|c| Path::new(c).file_name())
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let untrusted_profile = spec.profile == "untrusted";
    let browser_like = spec.profile == "browser"
        || (!untrusted_profile
            && ["firefox", "chromium", "chrome", "brave", "safari", "msedge"]
                .iter()
                .any(|n| program_name.contains(n)));
    // LaunchServices/AppKit bootstrap is what lets real GUI apps and headless
    // browsers register. It is never granted to the `untrusted` profile.
    let allow_gui_services = (spec.display != Display::Off && !untrusted_profile) || browser_like;

    // ---- profile ----------------------------------------------------------
    let mut p = String::new();
    p.push_str("(version 1)\n");
    p.push_str("(deny default)\n");

    p.push_str("; --- process / basic system operations ---\n");
    p.push_str("(allow process-exec*)\n");
    p.push_str("(allow process-fork)\n");
    p.push_str("(allow signal (target same-sandbox))\n");
    p.push_str("(allow sysctl-read)\n");
    p.push_str("(allow ipc-posix-shm)\n");
    // Minimal safe baseline services: logging, user/group lookup, network
    // configuration and certificate trust evaluation (TLS verification in curl,
    // cargo and friends needs TrustEvaluationAgent). Everything else stays denied
    // unless an explicit capability asks for it.
    p.push_str("(allow system-info)\n");
    for svc in [
        "com.apple.system.logger",
        "com.apple.logd",
        // libsystem log submission; every process looks it up while logging
        // (denying it floods the violation log ~250x per command, no lateral control)
        "com.apple.diagnosticd",
        "com.apple.TrustEvaluationAgent",
        "com.apple.trustd.agent",
        "com.apple.trustd",
        "com.apple.system.opendirectoryd.libinfo",
        "com.apple.SystemConfiguration.configd",
    ] {
        rule_name(&mut p, "allow", svc);
    }
    // App-patch mach grants (add-only, exact names / prefixes). Emitted before
    // the hard denies below so a hard-denied service stays denied even if a
    // validation bug ever let one through (resolve() already refuses it).
    if !spec.mach.is_empty() || !spec.mach_prefixes.is_empty() {
        p.push_str("; app-patch mach-lookup grants (add-only; hard-denied services stay denied)\n");
        for svc in &spec.mach {
            rule_name(&mut p, "allow", svc);
        }
        for pfx in &spec.mach_prefixes {
            rule_name_filter(&mut p, "allow mach-lookup", "global-name-prefix", pfx);
            rule_name_filter(&mut p, "allow mach-lookup", "local-name-prefix", pfx);
        }
        let mut svcs: Vec<String> = spec.mach.clone();
        svcs.extend(spec.mach_prefixes.iter().map(|p| format!("{p}*")));
        notes.push(format!(
            "macOS mach-lookup granted by the app patch (add-only; clipboard/keychain/TCC/window-server stay denied): {}",
            svcs.join(" ")
        ));
    }
    // Clipboard / window server / security daemons stay denied in the baseline.
    rule_name(&mut p, "deny", "com.apple.pasteboard.1");
    rule_name(&mut p, "deny", "com.apple.windowserver.active");
    rule_name(&mut p, "deny", "com.apple.securityd");
    // macOS GUI / AppKit / LaunchServices services. These are required for
    // AppKit windows, fonts, notifications and for Firefox/Chromium to even
    // start headless (they register with LaunchServices before entering
    // headless mode). Pasteboard / securityd / TCC remain explicitly denied.
    let gui_services = [
        "com.apple.lsd.mapdb",
        "com.apple.lsd.modifydb",
        "com.apple.coreservices.launchservicesd",
        "com.apple.CoreServices.coreservicesd",
        "com.apple.coreservices.appleevents",
        "com.apple.hiservices-xpcservice",
        "com.apple.bsd.dirhelper",
        "com.apple.system.notification_center",
        "com.apple.distributed_notifications@Uv3",
        "com.apple.distributed_notifications@1v3",
        "com.apple.CARenderServer",
        "com.apple.windowmanager.server",
        "com.apple.windowmanager.dragserver",
        "com.apple.dock.fullscreen",
        "com.apple.dock.server",
        "com.apple.window_proxies",
        "com.apple.MenuBarAgent.systemservices",
        "com.apple.fonts",
        "com.apple.FontObjectsServer",
        "com.apple.FontRegistry.FontRegistryUIAgent",
        "com.apple.iconservices",
        "com.apple.iconservices.store",
        "com.apple.coreservices.sharedfilelistd.xpc",
    ];
    if spec.display != Display::Off {
        // macOS equivalent of a display server: a WindowServer client connection.
        // Pasteboard remains denied above; TCC still governs desktop capture.
        rule_name(&mut p, "allow", "com.apple.windowserver.active");
    }
    if spec.display != Display::Off || browser_like {
        p.push_str("(allow user-preference-read)\n");
    }
    if allow_gui_services {
        for svc in gui_services {
            rule_name(&mut p, "allow", svc);
        }
        notes.push(
            "macOS GUI: LaunchServices/AppKit registration services are allowed (host app launch via open/NSWorkspace still fails closed because RunningBoard/launch helpers stay denied; pasteboard/securityd/TCC remain denied; A16)"
                .to_string(),
        );
    } else if untrusted_profile && spec.display != Display::Off {
        notes.push(
            "macOS untrusted: LaunchServices/AppKit bootstrap services remain denied even with a display override; GUI apps that require registration may fail (fail-closed)"
                .to_string(),
        );
    }
    if browser_like {
        // Browsers need their own XPC name prefixes and an embedded WebKit
        // service namespace; this is profile/command-scoped (A16).
        for prefix in [
            "org.mozilla.",
            "org.chromium.",
            "com.google.Chrome.",
            "com.google.Chrome.helper.",
            "com.brave.Browser.",
            "com.apple.WebKit.",
        ] {
            rule_name_filter(&mut p, "allow mach-lookup", "global-name-prefix", prefix);
            rule_name_filter(&mut p, "allow mach-lookup", "local-name-prefix", prefix);
            rule_name_filter(&mut p, "allow mach-register", "global-name-prefix", prefix);
            rule_name_filter(&mut p, "allow mach-register", "local-name-prefix", prefix);
        }
        rule_name_filter(&mut p, "allow mach-lookup", "local-name-prefix", "Mozilla_");
        rule_name_filter(&mut p, "allow mach-register", "local-name-prefix", "Mozilla_");
    }

    if spec.audio == Audio::Full {
        for svc in [
            "com.apple.audio.coreaudiod",
            "com.apple.audio.audiohald",
            "com.apple.audio.AudioComponentRegistrar",
            "com.apple.audio.AudioQueueServer",
            "com.apple.audio.SystemSoundServer",
            "com.apple.coremedia.videodecoder",
            "com.apple.coremedia.audiodecoder",
        ] {
            rule_name(&mut p, "allow", svc);
        }
    }

    if !spec.devices.is_empty() || spec.input != Input::Off {
        // macOS has no /dev/dri or /dev/input; GPU/HID access goes through IOKit.
        p.push_str("(allow iokit-open)\n");
        for d in &spec.devices {
            p.push_str(&format!("; device grant: {d:?}\n"));
        }
        if gpu_granted {
            // Metal runtime shader compilation talks to this XPC service; without
            // it makeLibraryWithSource/newComputePipelineState fails with
            // "Unable to reach MTLCompilerService ... Sandbox restriction".
            rule_name(&mut p, "allow", "com.apple.MTLCompilerService");
        }
        if spec.input != Input::Off {
            // Seatbelt has no joystick-vs-keyboard distinction here: the
            // IOKit grant covers all HID devices. Say so in the profile and in
            // the launch summary rather than implying `joystick` is narrow.
            p.push_str("; input grant: IOKit open (macOS cannot distinguish joystick from all HID)\n");
            for svc in [
                "com.apple.iohideventsystem",
                "com.apple.backboard.hid-services.xpc",
            ] {
                rule_name(&mut p, "allow", svc);
            }
            notes.push(
                "macOS input: Seatbelt cannot split joystick from keyboard/mouse; `input = joystick` grants broad IOKit HID access (same as `all` on macOS)"
                    .to_string(),
            );
        }
        if !spec.devices.is_empty() {
            notes.push(
                "macOS devices: IOKit open is granted broadly for the requested device classes (no per-class DRM/HID filter in Seatbelt)"
                    .to_string(),
            );
        }
    }

    // ---- network ----------------------------------------------------------
    // Host network grants IP sockets (and bind/inbound), not arbitrary host
    // Unix sockets: those are only granted explicitly (dbus proxy, etc.).
    match spec.net {
        Net::Host => {
            p.push_str("(allow network-outbound (remote ip))\n");
            p.push_str("(allow network-inbound)\n");
            p.push_str("(allow network-bind)\n");
            p.push_str("(allow system-socket)\n");
        }
        Net::Off => p.push_str("(deny network*)\n"),
    }

    // ---- filesystem: reads open, writes denied ----------------------------
    p.push_str("; reads are open by default; masks are appended below\n");
    p.push_str("(allow file-read*)\n");
    p.push_str("; writes are denied by default; explicit grants are appended below\n");
    p.push_str("(deny file-write*)\n");
    for dev in ["/dev/null", "/dev/tty"] {
        rule(&mut p, "allow file-write*", "literal", Path::new(dev));
    }
    // Raw mode / terminal size: ioctl is denied by `(deny default)`; allow it
    // only on this session's tty devices so TUI apps don't fail with EPERM.
    p.push_str("; terminal raw mode + window size: ioctl only on this session's tty\n");
    let mut ttys: Vec<PathBuf> = Vec::new();
    #[cfg(target_os = "macos")]
    ttys.extend(stdio_tty_devices());
    emit_tty_ioctl_rules(&mut p, &ttys);
    if spec.pty {
        // Opt-in (app/env `pty = true`): terminal multiplexers allocate a pty
        // via /dev/ptmx and open the kernel-assigned slave /dev/ttysNNN
        // read-write + ioctl (termios/winsize). Both are denied by the global
        // `(deny file-write*)` / `(deny default)` otherwise, which tmux reports
        // as "create window failed: fork failed: Operation not permitted".
        rule(&mut p, "allow file-write*", "literal", Path::new("/dev/ptmx"));
        rule(&mut p, "allow file-ioctl", "literal", Path::new("/dev/ptmx"));
        p.push_str("(allow file-write* (regex \"^/dev/ttys[0-9]+$\"))\n");
        p.push_str("(allow file-ioctl (regex \"^/dev/ttys[0-9]+$\"))\n");
        // A multiplexer server/client talk over a unix socket they create in
        // the box's own writable dirs; `network-outbound` is restricted to
        // remote IP otherwise, so Unix socket connects fail with EPERM. Only
        // the box's private dirs are opened (host tmux/docker sockets stay
        // denied: container denies are emitted later and last-match-wins).
        for d in [&home_env, &tmp, &run] {
            rule(&mut p, "allow network-outbound", "subpath", d);
        }
        notes.push(
            "pty: /dev/ptmx + /dev/ttysNNN write/ioctl granted; unix-socket outbound inside the box's private HOME/TMPDIR/XDG_RUNTIME_DIR allowed (terminal multiplexers; existing host /dev/ttys* share the path space)"
                .to_string(),
        );
    }
    if spec.net == Net::Host {
        // macOS resolves DNS through mDNSResponder's Unix socket; it is the one
        // host Unix socket a host-network box always needs.
        let mdns = canonical(Path::new("/private/var/run/mDNSResponder"));
        rule(&mut p, "allow file-read*", "literal", &mdns);
        rule(&mut p, "allow file-write*", "literal", &mdns);
        rule(&mut p, "allow network-outbound", "literal", &mdns);
    }
    // macOS Foundation atomic writes (NSDataWritingAtomic -> NSIRD_* under
    // TemporaryItems), mktemp, xcrun and several system tools use the
    // per-user Darwin temp dir from confstr(_CS_DARWIN_USER_TEMP_DIR) and
    // ignore TMPDIR. Without this grant ordinary GUI/CLI apps fail with
    // "Operation not permitted" even when writing to an allowed path.
    if spec.home == HomeMode::OverlayEphemeral {
        notes.push(
            "macOS Darwin temp dir is not writable for overlay-ephemeral: TMPDIR is the private per-run dir (Foundation tools that ignore TMPDIR may fail; fail-closed)"
                .to_string(),
        );
    } else {
        #[cfg(target_os = "macos")]
        if let Some(dtemp) = darwin_user_temp_dir() {
            let dtemp = canonical(&dtemp);
            rule(&mut p, "allow file-write*", "subpath", &dtemp);
            notes.push(format!(
                "macOS Darwin temp dir {} is writable (Foundation atomic writes/system tools ignore TMPDIR; shared per-user ephemeral dir, not cleaned by boxpi)",
                dtemp.display()
            ));
        }
    }

    // Host path grants: real binds (passthrough, shared caches, rw) and ro
    // views, emitted broad-to-narrow so the more specific path wins
    // (SBPL is last-match-wins). Masks are appended afterwards and still
    // override every grant.
    let mut host_grants: Vec<(usize, bool, &Path)> = Vec::new();
    for pth in &spec.passthrough {
        host_grants.push((pth.components().count(), true, pth.as_path()));
    }
    for pth in &spec.shared_caches {
        host_grants.push((pth.components().count(), true, pth.as_path()));
    }
    for pth in &spec.ro {
        host_grants.push((pth.components().count(), false, pth.as_path()));
    }
    for pth in &spec.rw {
        host_grants.push((pth.components().count(), true, pth.as_path()));
    }
    host_grants.sort_by_key(|(depth, _, pth)| (*depth, *pth));
    for (_, writable, pth) in host_grants {
        let pth = canonical(pth);
        let f = filter_for(&pth);
        if writable {
            rule(&mut p, "allow file-write*", f, &pth);
        } else {
            rule(&mut p, "deny file-write*", f, &pth);
        }
    }

    // secret masks + exec surface (always after host grants)
    append_secret_masks(&mut p, spec, &host_home);
    append_exec_masks(&mut p, spec, &host_home, private_mask_home);

    // Hide boxpi's state directory (other apps' private homes/temp dirs and
    // overlay uppers); then allow only this key's own dirs.
    rule(&mut p, "deny file-read*", "subpath", &state);
    rule(&mut p, "deny file-write*", "subpath", &state);
    for a in [&state, &key_root] {
        rule(&mut p, "allow file-read-metadata", "literal", a);
    }
    if home_writable {
        rule(&mut p, "allow file-read*", "subpath", &home_env);
        rule(&mut p, "allow file-write*", "subpath", &home_env);
    }
    for d in [&tmp, &run] {
        rule(&mut p, "allow file-read*", "subpath", d);
        rule(&mut p, "allow file-write*", "subpath", d);
    }

    // narrow: a target that lives inside a masked parent must be allowed back
    // as a literal after the parent deny (read+write, matching Linux's
    // `narrow_rebind`). A narrow that merely removes an explicit file mask needs
    // no extra rule: reads are already allowed globally and writes still come
    // only from an explicit rw/narrow_rebind grant.
    let mut narrow_targets: Vec<PathBuf> = Vec::new();
    for pth in &spec.narrow_rebind {
        let p = canonical(pth);
        if !narrow_targets.contains(&p) {
            narrow_targets.push(p);
        }
    }
    for pth in narrow_targets {
        let f = filter_for(&pth);
        rule(&mut p, "allow file-read*", f, &pth);
        rule(&mut p, "allow file-write*", f, &pth);
        if let Some(parent) = pth.parent() {
            rule(&mut p, "allow file-read-metadata", "literal", parent);
        }
    }

    // container sockets: never reachable (even if the host runs Docker Desktop)
    for (c, is_dir) in container_denies(spec) {
        let c = canonical(&c);
        let f = if is_dir { "subpath" } else { "literal" };
        rule(&mut p, "deny file-read*", f, &c);
        rule(&mut p, "deny file-write*", f, &c);
        if !is_dir {
            // network* / (remote ip) does not cover Unix sockets, but a broad
            // network-outbound rule would; deny the socket explicitly as well
            // (SBPL last-match-wins).
            rule(&mut p, "deny network-outbound", "literal", &c);
            rule(&mut p, "deny network-bind", "literal", &c);
        }
    }

    // dbus = portals: the runtime already started xdg-dbus-proxy; expose only
    // its socket (macOS normally has no D-Bus, so this fails closed upstream).
    let mut dbus_socket: Option<PathBuf> = None;
    if spec.dbus == Dbus::Portals {
        match rt.dbus_socket.as_ref() {
            Some(sock) => {
                let sock = canonical(sock);
                rule(&mut p, "allow file-read*", "literal", &sock);
                rule(&mut p, "allow file-write*", "literal", &sock);
                rule(&mut p, "allow network-outbound", "literal", &sock);
                dbus_socket = Some(sock);
            }
            None => notes.push(
                "dbus=portals is Linux-only (xdg-dbus-proxy): no D-Bus session/portal capability is \
                 granted on macOS (fail-closed)"
                    .to_string(),
            ),
        }
    }

    // ---- environment ------------------------------------------------------
    let mut env = envs::select(spec, None);
    // Linux audio transports do not exist on macOS (audio=full maps to a
    // CoreAudio mach-lookup allowlist instead).
    env.retain(|(k, _)| k != "PULSE_SERVER" && k != "PIPEWIRE_REMOTE");
    if spec.dbus == Dbus::Portals && dbus_socket.is_none() {
        env.retain(|(k, _)| k != "DBUS_SESSION_BUS_ADDRESS");
    }
    let set = |env: &mut Vec<(String, String)>, k: &str, v: String| {
        env.retain(|(x, _)| x != k);
        env.push((k.to_string(), v));
    };
    set(&mut env, "HOME", home_env.display().to_string());
    // CoreFoundation/AppKit read CFFIXED_USER_HOME in preference to HOME when
    // resolving NSHomeDirectory(); without it GUI apps ignore the private HOME
    // and try to write into the real (denied) ~/Library.
    set(&mut env, "CFFIXED_USER_HOME", home_env.display().to_string());
    set(&mut env, "TMPDIR", tmp.display().to_string());
    set(&mut env, "XDG_RUNTIME_DIR", run.display().to_string());
    if spec.pty {
        // tmux ignores TMPDIR and defaults to /tmp/tmux-<uid> (on macOS
        // /private/tmp, the host's socket dir, which is not writable here).
        // Point it at the box's own tmp so the server and socket stay inside.
        set(&mut env, "TMUX_TMPDIR", tmp.display().to_string());
    }
    if let Some(sock) = &dbus_socket {
        set(
            &mut env,
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", sock.display()),
        );
    }
    if browser_like {
        // Firefox's own macOS Seatbelt sandbox cannot re-initialise inside our
        // sandbox-exec (Seatbelt returns `forbidden-sandbox-reinit`). Disable
        // the inner Firefox sandbox; the outer boxpi Seatbelt profile remains
        // the boundary (see docs/boundary.md A16 for the tradeoff).
        if program_name.contains("firefox") || spec.profile == "browser" {
            for k in [
                "MOZ_DISABLE_CONTENT_SANDBOX",
                "MOZ_DISABLE_GPU_SANDBOX",
                "MOZ_DISABLE_SOCKET_PROCESS_SANDBOX",
                "MOZ_DISABLE_RDD_SANDBOX",
                "MOZ_DISABLE_UTILITY_SANDBOX",
            ] {
                set(&mut env, k, "1".to_string());
            }
        }
        notes.push(
            "macOS browser: Firefox inner sandbox is disabled via MOZ_DISABLE_* because Seatbelt forbids nested sandbox-init (outer boxpi Seatbelt profile remains the boundary)"
                .to_string(),
        );
    }
    for (k, v) in &spec.env_extra {
        set(&mut env, k, v.clone());
    }
    // ---- in-box boundary manifest ----------------------------------------
    // Written into the box's private XDG_RUNTIME_DIR so processes inside (an
    // agent) can read the effective grants instead of probing by trial writes.
    let boundary_path = run.join("boxpi-boundary.txt");
    std::fs::write(&boundary_path, spec.boundary_manifest(home_label, &notes))
        .map_err(|e| format!("boundary manifest {}: {e}", boundary_path.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&boundary_path, std::fs::Permissions::from_mode(0o400));
    }
    for (k, v) in [
        ("BOXPI_INSIDE", "1".to_string()),
        ("BOXPI_PROFILE", spec.profile.clone()),
        ("BOXPI_KEY", spec.key.clone()),
        ("BOXPI_BOUNDARY", boundary_path.display().to_string()),
    ] {
        set(&mut env, k, v);
    }

    // ---- argv: sandbox-exec -p PROFILE env -i K=V ... COMMAND -----------
    let mut args: Vec<OsString> = Vec::new();
    args.push(OsString::from("-p"));
    args.push(OsString::from(p));
    args.push(OsString::from("/usr/bin/env"));
    args.push(OsString::from("-i"));
    for (k, v) in env {
        args.push(OsString::from(format!("{k}={v}")));
    }
    for c in &spec.command {
        args.push(c.clone());
    }

    Ok(Compiled {
        program: PathBuf::from("/usr/bin/sandbox-exec"),
        args,
        inherit: Vec::new(),
        notes,
        home_label: Some(home_label.to_string()),
        clear_env: true,
        cleanup,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::KeyDirs;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("boxpi-sb-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn test_spec(dir: &Path, home: HomeMode, net: Net, display: Display) -> Spec {
        let host_home = dir.join("hosthome");
        std::fs::create_dir_all(&host_home).unwrap();
        let secret = host_home.join(".ssh");
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::write(secret.join("id_test"), "secret").unwrap();
        let rw = dir.join("rw");
        std::fs::create_dir_all(&rw).unwrap();
        let exec = host_home.join(".bashrc");
        std::fs::write(&exec, "x").unwrap();
        let passthrough = host_home.join(".pi");
        std::fs::create_dir_all(&passthrough).unwrap();
        let narrow = passthrough.join("auth.json");
        std::fs::write(&narrow, "cred").unwrap();

        Spec {
            profile: "agent".into(),
            key: "test_key".into(),
            home,
            display,
            dbus: Dbus::Off,
            audio: Audio::Off,
            input: Input::Off,
            net,
            seccomp: SeccompMode::Strict,
            cache: crate::policy::CacheMode::Private,
            userns: UsernsMode::Deny,
            devices: vec![],
            mask_read_dirs: vec![secret],
            mask_read_files: vec![],
            mask_exec_dirs: vec![],
            mask_exec_files: vec![exec],
            mask_exec_bins: vec![PathBuf::from("/usr/bin/sudo")],
            passthrough: vec![passthrough],
            ro: vec![],
            shared_caches: vec![],
            narrow: vec![narrow.clone()],
            narrow_rebind: vec![narrow],
            mach: vec![],
            mach_prefixes: vec![],
            pty: false,
            env_extra: vec![("BOXPI_TEST".into(), "1".into())],
            rw: vec![rw],
            auto_rw: vec![],
            host_home,
            uid: 501,
            mem_max: 0,
            tasks_max: 0,
            cpu_quota: 0,
            cpu_time: 0,
            tmpfs_size: 0,
            fsize: 0,
            nofile: 64,
            command: vec!["/bin/echo".into(), "hi".into()],
            cwd: dir.to_path_buf(),
        }
    }

    fn test_dirs(dir: &Path) -> KeyDirs {
        let root = dir.join("key");
        let apphome = root.join("home");
        std::fs::create_dir_all(&apphome).unwrap();
        KeyDirs {
            root: root.clone(),
            upper: root.join("upper"),
            work: root.join("work"),
            apphome,
            stub: root.join("stub"),
        }
    }

    fn args_strings(c: &Compiled) -> Vec<String> {
        c.args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect()
    }

    #[test]
    fn profile_is_fail_closed_and_ordered() {
        let d = scratch("profile");
        let spec = test_spec(&d, HomeMode::OverlayPersist, Net::Off, Display::Off);
        let dirs = test_dirs(&d);
        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        assert_eq!(c.program, Path::new("/usr/bin/sandbox-exec"));
        assert_eq!(c.args[0], OsString::from("-p"));
        let profile = c.args[1].to_string_lossy().to_string();

        assert!(profile.contains("(deny default)"));
        assert!(profile.contains("(allow file-read*)"));
        assert!(profile.contains("(deny file-write*)"));
        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains("(deny file-read* (subpath \""));
        assert!(profile.contains("(deny process-exec* (literal \"/usr/bin/sudo\"))"));
        // The rw allow is followed by the mask denies (last match wins).
        let rw_path = canonical(&spec.rw[0]);
        let rw_pos = profile
            .find(&format!(
                "(allow file-write* (subpath \"{}\"))",
                rw_path.display()
            ))
            .unwrap();
        let mask_path = canonical(&spec.mask_read_dirs[0]);
        let mask_pos = profile
            .rfind(&format!(
                "(deny file-read* (subpath \"{}\"))",
                mask_path.display()
            ))
            .unwrap();
        assert!(
            rw_pos < mask_pos,
            "masks must be re-asserted after rw grants"
        );
        // passthrough is allowed *before* the masks (mask wins, last-match-wins).
        let pass_path = canonical(&spec.passthrough[0]);
        let pass_pos = profile
            .find(&format!(
                "(allow file-write* (subpath \"{}\"))",
                pass_path.display()
            ))
            .unwrap();
        let first_mask_pos = profile.find("(deny file-read* (subpath \"").unwrap();
        assert!(pass_pos < first_mask_pos, "passthrough must precede masks");
        // Container sockets are denied at both the file and network layers.
        let docker_sock = canonical(&spec.host_home).join(".docker/run/docker.sock");
        assert!(profile.contains(&format!(
            "(deny network-outbound (literal \"{}\"))",
            docker_sock.display()
        )));
        // The narrow file is allowed back after the mask.
        let narrow_path = canonical(&spec.narrow_rebind[0]);
        let narrow_pos = profile
            .rfind(&format!(
                "(allow file-write* (literal \"{}\"))",
                narrow_path.display()
            ))
            .unwrap();
        assert!(narrow_pos > mask_pos);
        // Environment is allowlisted, HOME is the private dir, host env is cleared.
        assert!(c.clear_env);
        let envs = args_strings(&c);
        assert!(envs.contains(&format!("HOME={}", canonical(&dirs.apphome).display())));
        assert!(envs.contains(&format!(
            "CFFIXED_USER_HOME={}",
            canonical(&dirs.apphome).display()
        )));
        // A private HOME is sandbox-owned; secret masks must only deny the host path.
        let private_ssh = canonical(&dirs.apphome).join(".ssh");
        assert!(
            !profile.contains(&format!(
                "(deny file-read* (subpath \"{}\"))",
                private_ssh.display()
            )),
            "secret masks must not be mirrored into the private HOME"
        );
        assert!(envs.contains(&"BOXPI_INSIDE=1".to_string()));
        assert!(envs.contains(&"BOXPI_TEST=1".to_string()));
        // overlay-persist is mapped, never a writable real HOME
        assert_eq!(c.home_label.as_deref(), Some("dir-persist"));
        assert!(c
            .notes
            .iter()
            .any(|n| n.contains("overlay-persist mapped to dir-persist")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn app_mach_grants_emit_lookup_rules_before_hard_denies() {
        let d = scratch("mach-svc");
        let mut spec = test_spec(&d, HomeMode::OverlayPersist, Net::Off, Display::Off);
        spec.mask_read_dirs.clear();
        spec.mach = vec!["com.apple.CoreSimulator.CoreSimulatorService".into()];
        spec.mach_prefixes = vec!["com.apple.dt.".into()];
        let dirs = test_dirs(&d);
        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        let profile = c.args[1].to_string_lossy().to_string();
        assert!(profile.contains(
            "(allow mach-lookup (global-name \"com.apple.CoreSimulator.CoreSimulatorService\"))"
        ));
        assert!(profile.contains("(allow mach-lookup (global-name-prefix \"com.apple.dt.\"))"));
        // Hard denies come after the app grants (last match wins).
        let allow_pos = profile
            .find("com.apple.CoreSimulator.CoreSimulatorService")
            .unwrap();
        let deny_pos = profile
            .find("(deny mach-lookup (global-name \"com.apple.pasteboard.1\"))")
            .unwrap();
        assert!(allow_pos < deny_pos, "hard deny must be re-asserted after app grants");
        assert!(c
            .notes
            .iter()
            .any(|n| n.contains("mach-lookup granted by the app patch")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tty_ioctl_is_scoped_to_terminal_devices() {
        let d = scratch("tty");
        let mut spec = test_spec(&d, HomeMode::Ro, Net::Off, Display::Off);
        spec.mask_read_dirs.clear();
        spec.rw.clear();
        spec.passthrough.clear();
        spec.narrow_rebind.clear();
        spec.mask_exec_files.clear();
        spec.mask_exec_bins.clear();
        spec.command = vec!["/bin/true".into()];
        let dirs = test_dirs(&d);
        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        let profile = c.args[1].to_string_lossy().to_string();
        // node setRawMode / readline / ncurses need ioctl on the session tty,
        // which `(deny default)` otherwise blocks (setRawMode EPERM).
        assert!(profile.contains("(allow file-ioctl (literal \"/dev/tty\"))"));
        // Never a blanket ioctl grant over all of /dev.
        assert!(!profile.contains("(allow file-ioctl)\n"));
        assert!(!profile.contains("(allow file-ioctl (subpath \"/dev"));
        // The inheritable tty device itself is granted (helper-level check so
        // it does not depend on whether `cargo test` has a controlling tty).
        let mut rules = String::new();
        emit_tty_ioctl_rules(&mut rules, &[PathBuf::from("/dev/ttys042")]);
        assert!(rules.contains("(allow file-ioctl (literal \"/dev/tty\"))"));
        assert!(rules.contains("(allow file-ioctl (literal \"/dev/ttys042\"))"));
        // Deny-default stays first; the ioctl allow never precedes it.
        assert!(profile.find("(deny default)").unwrap() < profile.find("(allow file-ioctl").unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn pty_is_opt_in_and_scoped() {
        let d = scratch("pty");
        // Default (pty = false): no pty or unix-socket grants at all.
        let off = test_spec(&d, HomeMode::Ro, Net::Host, Display::Off);
        assert!(!off.pty);
        let dirs = test_dirs(&d);
        let c = compile(&off, &dirs, &Runtime::default()).unwrap();
        let profile = c.args[1].to_string_lossy().to_string();
        assert!(!profile.contains("/dev/ptmx"));
        assert!(!profile.contains("/dev/ttys[0-9]"));
        let envs = args_strings(&c);
        assert!(!envs.iter().any(|e| e.starts_with("TMUX_TMPDIR=")));

        // Opt-in: /dev/ptmx + slave /dev/ttysNNN write/ioctl, unix socket
        // outbound only inside the box's private dirs, TMUX_TMPDIR redirected.
        let mut on = test_spec(&d, HomeMode::Ro, Net::Host, Display::Off);
        on.pty = true;
        let c = compile(&on, &dirs, &Runtime::default()).unwrap();
        let profile = c.args[1].to_string_lossy().to_string();
        assert!(profile.contains("(allow file-write* (literal \"/dev/ptmx\"))"));
        assert!(profile.contains("(allow file-ioctl (literal \"/dev/ptmx\"))"));
        assert!(profile.contains("(allow file-write* (regex \"^/dev/ttys[0-9]+$\"))"));
        assert!(profile.contains("(allow file-ioctl (regex \"^/dev/ttys[0-9]+$\"))"));
        assert!(profile.contains("(allow network-outbound (subpath \""));
        assert!(!profile.contains("(allow network-outbound (literal \"/private/tmp"));
        // The unix-socket allow must come after the global write deny and
        // before the hard container-socket denies (last match wins).
        let deny_w = profile.find("(deny file-write*)\n").unwrap();
        let allow_pty = profile.find("(allow file-write* (literal \"/dev/ptmx\"))").unwrap();
        assert!(deny_w < allow_pty);
        let envs = args_strings(&c);
        let tmpdir = envs
            .iter()
            .find_map(|e| e.strip_prefix("TMUX_TMPDIR="))
            .expect("TMUX_TMPDIR set when pty is on");
        assert!(tmpdir.contains("/tmp") && !tmpdir.starts_with("/private/tmp"));
        assert!(c.notes.iter().any(|n| n.contains("pty:")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn net_host_and_ro() {
        let d = scratch("host");
        let mut spec = test_spec(&d, HomeMode::Ro, Net::Host, Display::Off);
        spec.mask_read_dirs.clear();
        spec.rw.clear();
        spec.passthrough.clear();
        spec.narrow_rebind.clear();
        spec.mask_exec_files.clear();
        spec.mask_exec_bins.clear();
        spec.command = vec!["/bin/true".into()];
        let dirs = test_dirs(&d);
        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        let profile = c.args[1].to_string_lossy().to_string();
        assert!(profile.contains("(allow network-outbound (remote ip))"));
        assert!(profile.contains("(allow network-inbound)"));
        assert!(profile.contains("(allow network-bind)"));
        assert!(!profile.contains("(allow network*)"));
        // No home/tmp write grants at all; only /dev/null and /dev/tty.
        assert!(!profile.contains(&format!(
            "(allow file-write* (subpath \"{}\"))",
            canonical(&spec.host_home).display()
        )));
        assert_eq!(c.home_label.as_deref(), Some("ro"));
        let envs = args_strings(&c);
        assert!(envs.contains(&format!("HOME={}", canonical(&spec.host_home).display())));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ephemeral_home_is_wiped() {
        let d = scratch("ephemeral");
        let spec = test_spec(&d, HomeMode::OverlayEphemeral, Net::Host, Display::Off);
        let dirs = test_dirs(&d);
        let stale = dirs.root.join("ephemeral-home").join("stale");
        std::fs::create_dir_all(&stale).unwrap();
        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        assert_eq!(c.home_label.as_deref(), Some("ephemeral-home"));
        assert!(!stale.exists());
        assert!(dirs.root.join("ephemeral-home").is_dir());
        assert!(c.notes.iter().any(|n| n.contains("overlay-ephemeral")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn grants_are_linked_into_private_home() {
        let d = scratch("grants");
        let mut spec = test_spec(&d, HomeMode::DirPersist, Net::Host, Display::Off);
        let downloads = spec.host_home.join("Downloads");
        std::fs::create_dir_all(&downloads).unwrap();
        spec.rw.push(downloads.clone());
        let dirs = test_dirs(&d);
        // A container-local ~/.pi from an earlier run must be preserved, not deleted.
        let old = dirs.apphome.join(".pi/agent/old.txt");
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::fs::write(&old, "local").unwrap();

        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        let home = canonical(&dirs.apphome);
        let pi_link = home.join(".pi");
        assert!(std::fs::symlink_metadata(&pi_link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            std::fs::read_link(&pi_link).unwrap(),
            canonical(&spec.passthrough[0])
        );
        assert!(home.join(".pi.boxpi-local/agent/old.txt").is_file());
        let dl_link = home.join("Downloads");
        assert!(std::fs::symlink_metadata(&dl_link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_link(&dl_link).unwrap(), canonical(&downloads));

        // narrow gets an explicit read+write literal allow even without passthrough.
        let profile = c.args[1].to_string_lossy().to_string();
        let narrow = canonical(&spec.narrow[0]);
        assert!(profile.contains(&format!(
            "(allow file-read* (literal \"{}\"))",
            narrow.display()
        )));
        assert!(profile.contains(&format!(
            "(allow file-write* (literal \"{}\"))",
            narrow.display()
        )));
        // Exec-surface masks are mirrored inside the private HOME too.
        let private_bashrc = home.join(".bashrc");
        assert!(profile.contains(&format!(
            "(deny file-write* (literal \"{}\"))",
            private_bashrc.display()
        )));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ro_and_rw_nesting_is_depth_ordered() {
        let d = scratch("ro-order");
        let mut spec = test_spec(&d, HomeMode::DirPersist, Net::Host, Display::Off);
        let pi = spec.host_home.join(".pi");
        let sessions = pi.join("agent/sessions");
        std::fs::create_dir_all(&sessions).unwrap();
        spec.passthrough.clear();
        spec.ro.push(pi.clone());
        spec.rw.push(sessions.clone());
        let dirs = test_dirs(&d);
        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        let profile = c.args[1].to_string_lossy().to_string();
        let ro_pos = profile
            .find(&format!("(deny file-write* (subpath \"{}\"))", canonical(&pi).display()))
            .expect("ro deny");
        let rw_pos = profile
            .find(&format!(
                "(allow file-write* (subpath \"{}\"))",
                canonical(&sessions).display()
            ))
            .expect("nested rw allow");
        assert!(ro_pos < rw_pos, "deeper rw must be emitted after ro parent");

        // Reverse nesting: rw parent, ro child -> child deny wins.
        let mut spec2 = test_spec(&d, HomeMode::DirPersist, Net::Host, Display::Off);
        let extensions = pi.join("agent/extensions");
        std::fs::create_dir_all(&extensions).unwrap();
        spec2.passthrough.clear();
        spec2.rw.push(pi.clone());
        spec2.ro.push(extensions.clone());
        let dirs2 = test_dirs(&d);
        let dirs2 = KeyDirs { root: dirs2.root.join("2"), ..dirs2 };
        let c = compile(&spec2, &dirs2, &Runtime::default()).unwrap();
        let profile = c.args[1].to_string_lossy().to_string();
        let rw_pos = profile
            .find(&format!("(allow file-write* (subpath \"{}\"))", canonical(&pi).display()))
            .expect("rw allow");
        let ro_pos = profile
            .find(&format!(
                "(deny file-write* (subpath \"{}\"))",
                canonical(&extensions).display()
            ))
            .expect("nested ro deny");
        assert!(rw_pos < ro_pos, "deeper ro must be emitted after rw parent");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn shared_caches_are_visible_writable_and_note_is_loud() {
        let d = scratch("shared-cache");
        let mut spec = test_spec(&d, HomeMode::DirPersist, Net::Host, Display::Off);
        let pip = spec.host_home.join(".cache/pip");
        std::fs::create_dir_all(&pip).unwrap();
        spec.shared_caches = vec![pip.clone()];
        spec.cache = crate::policy::CacheMode::Shared;
        let dirs = test_dirs(&d);
        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        let profile = c.args[1].to_string_lossy().to_string();
        let pip = canonical(&pip);
        assert!(profile.contains(&format!(
            "(allow file-write* (subpath \"{}\"))",
            pip.display()
        )));
        let link = canonical(&dirs.apphome).join(".cache/pip");
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_link(&link).unwrap(), pip);
        assert!(spec
            .notes()
            .iter()
            .any(|n| n.contains("shared package caches") && n.contains(".cache/pip")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn readonly_toolchain_links_do_not_clobber_private_files() {
        let d = scratch("ro-links");
        let spec = test_spec(&d, HomeMode::DirPersist, Net::Host, Display::Off);
        std::fs::create_dir_all(spec.host_home.join(".rustup")).unwrap();
        std::fs::write(spec.host_home.join(".gitconfig"), "[user]\n").unwrap();
        let dirs = test_dirs(&d);
        let existing = dirs.apphome.join(".gitconfig");
        std::fs::write(&existing, "private\n").unwrap();
        let _c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        let home = canonical(&dirs.apphome);
        assert!(std::fs::symlink_metadata(home.join(".rustup"))
            .unwrap()
            .file_type()
            .is_symlink());
        // Existing private file is kept as-is, not replaced by a host symlink.
        assert!(!std::fs::symlink_metadata(&existing)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_to_string(&existing).unwrap(), "private\n");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn dbus_portals_without_runtime_fails_closed() {
        let d = scratch("portals");
        let mut spec = test_spec(&d, HomeMode::DirPersist, Net::Off, Display::Off);
        spec.dbus = Dbus::Portals;
        let dirs = test_dirs(&d);
        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        let envs = args_strings(&c);
        assert!(!envs
            .iter()
            .any(|e| e.starts_with("DBUS_SESSION_BUS_ADDRESS=")));
        assert!(c
            .notes
            .iter()
            .any(|n| n.contains("dbus=portals is Linux-only")));
        let profile = c.args[1].to_string_lossy().to_string();
        assert!(!profile.contains("allow network-outbound (literal \""));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn display_wayland_maps_to_windowserver_and_keeps_pasteboard_denied() {
        let d = scratch("display");
        let spec = test_spec(&d, HomeMode::DirPersist, Net::Host, Display::Wayland);
        let dirs = test_dirs(&d);
        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        let profile = c.args[1].to_string_lossy().to_string();
        assert!(profile
            .contains("(allow mach-lookup (global-name \"com.apple.windowserver.active\"))"));
        assert!(profile.contains("(deny mach-lookup (global-name \"com.apple.pasteboard.1\"))"));
        assert!(profile.contains(
            "(allow mach-lookup (global-name \"com.apple.coreservices.launchservicesd\"))"
        ));
        assert!(profile.contains("(allow user-preference-read)"));
        let deny_pos = profile
            .find("(deny mach-lookup (global-name \"com.apple.windowserver.active\"))")
            .unwrap();
        let allow_pos = profile
            .find("(allow mach-lookup (global-name \"com.apple.windowserver.active\"))")
            .unwrap();
        assert!(deny_pos < allow_pos, "Seatbelt is last-match-wins");
        assert!(c
            .notes
            .iter()
            .any(|n| n.contains("maps to a macOS WindowServer connection")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn gpu_grant_allows_metal_compiler_and_plain_profile_does_not() {
        let d = scratch("metal");
        let mut spec = test_spec(&d, HomeMode::DirPersist, Net::Host, Display::Off);
        let dirs = test_dirs(&d);
        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        let profile = c.args[1].to_string_lossy().to_string();
        assert!(!profile.contains("com.apple.MTLCompilerService"));
        assert!(!profile.contains("(allow iokit-open)"));

        spec.devices = vec![Device::GpuRender];
        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        let profile = c.args[1].to_string_lossy().to_string();
        assert!(profile.contains("(allow iokit-open)"));
        assert!(profile
            .contains("(allow mach-lookup (global-name \"com.apple.MTLCompilerService\"))"));
        assert!(c.notes.iter().any(|n| n.contains("macOS GPU: IOKit")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn browser_profile_allows_extensions_and_disables_firefox_inner_sandbox() {
        let d = scratch("browser");
        let mut spec = test_spec(&d, HomeMode::DirPersist, Net::Host, Display::Off);
        spec.profile = "browser".into();
        spec.command = vec!["/Applications/Firefox.app/Contents/MacOS/firefox".into()];
        let dirs = test_dirs(&d);
        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        let profile = c.args[1].to_string_lossy().to_string();
        assert!(profile.contains(
            "(allow mach-lookup (global-name \"com.apple.coreservices.launchservicesd\"))"
        ));
        assert!(profile.contains("(allow mach-lookup (global-name-prefix \"org.mozilla.\"))"));
        assert!(profile.contains("(allow mach-register (global-name-prefix \"org.mozilla.\"))"));
        let envs = args_strings(&c);
        assert!(envs.contains(&"MOZ_DISABLE_CONTENT_SANDBOX=1".to_string()));
        assert!(envs.iter().any(|e| e.starts_with("MOZ_DISABLE_SOCKET_PROCESS_SANDBOX=1")));
        assert!(c.notes.iter().any(|n| n.contains("Firefox inner sandbox is disabled")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn narrow_gets_write_only_when_it_rebinds_a_masked_parent() {
        let d = scratch("narrow-write");
        let mut spec = test_spec(&d, HomeMode::DirPersist, Net::Host, Display::Off);
        let narrow = canonical(&spec.narrow[0]);
        spec.narrow_rebind.clear();
        let dirs = test_dirs(&d);
        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        let profile = c.args[1].to_string_lossy().to_string();
        assert!(!profile.contains(&format!(
            "(allow file-write* (literal \"{}\"))",
            narrow.display()
        )));
        // It is still readable via the global read allow, and not write-allowed.
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn resource_notes_are_explicit_about_enforced_and_missing_limits() {
        let d = scratch("limits");
        let mut spec = test_spec(&d, HomeMode::OverlayEphemeral, Net::Off, Display::Off);
        spec.profile = "untrusted".into();
        spec.mem_max = 2 * 1024 * 1024 * 1024;
        spec.tasks_max = 256;
        spec.cpu_time = 600;
        spec.tmpfs_size = 512 * 1024 * 1024;
        spec.fsize = 1024 * 1024 * 1024;
        spec.nofile = 1024;
        let dirs = test_dirs(&d);
        let c = compile(&spec, &dirs, &Runtime::default()).unwrap();
        let note = c
            .notes
            .iter()
            .find(|n| n.contains("macOS resource limits"))
            .expect("resource note");
        assert!(note.contains("RLIMIT_CPU=600s"));
        #[cfg(target_os = "macos")]
        assert!(note.contains("RLIMIT_NPROC="));
        assert!(note.contains("mem_max=2048M"));
        assert!(note.contains("tmpfs_size=512M"));
        assert!(note.contains("RLIMIT_FSIZE=1024M"));
        assert!(note.contains("RLIMIT_NOFILE=1024"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
