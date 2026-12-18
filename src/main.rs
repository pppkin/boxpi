use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;

mod backend;
mod doctor;
mod envs;
mod learn;
mod policy;
mod portals;
mod probe;
#[cfg(target_os = "linux")]
mod seccomp;
mod state;

#[cfg(target_os = "linux")]
use policy::Dbus;
use policy::{HomeMode, Net, Overrides, Spec};

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match dispatch(&args) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("boxpi: {e}");
            std::process::exit(1)
        }
    }
}

fn dispatch(args: &[OsString]) -> Result<i32, String> {
    let cmd = args
        .first()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    match cmd.as_str() {
        "run" => cmd_run(&args[1..]),
        "create" => cmd_create(&args[1..]),
        "enter" => cmd_enter(&args[1..]),
        "learn" => cmd_learn(&args[1..]),
        "probe" => probe::run(&args[1..]),
        "doctor" => doctor::run(),
        "du" => cmd_du(),
        "forget" => cmd_forget(&args[1..]),
        "_probe_batch" => probe::batch(&args[1..]),
        "" | "help" | "-h" | "--help" => {
            usage();
            Ok(0)
        }
        other => Err(format!("unknown subcommand `{other}` (try: boxpi help)")),
    }
}

fn usage() {
    println!(
        "\
boxpi — policy compiler + launcher for bubblewrap (Linux) / seatbelt (macOS) sandboxes

usage:
  boxpi run <profile> [options] -- <command...>  run inside the sandbox
  boxpi create <profile> --name <env> [--from-app NAME] [--rw PATH] [--ro PATH] [--force]
                                                 write envs/<env>.toml (named environment)
  boxpi enter <env> [--rw PATH] [--ro PATH] [--cwd-rw] [--no-rc] [--dry-run] [--quiet] [--no-log] [-- <command...>]
                                                 enter a named environment (default: $SHELL -l)
  boxpi learn <profile> [options] -- <command...> run once, suggest apps/<app>.toml grants
  boxpi probe [<profile>|<env>] [--name K]       boundary self-test (red/green table)
  boxpi doctor                                   dependency / capability probe
  boxpi du                                       size of every persist key
  boxpi forget <key>                             delete a key's upper/home

run / learn options:
  --name K         persist key (default: basename of the command)
  --app NAME       apply compatibility patch apps/NAME.toml (default: basename of the command)
  --ephemeral      force overlay-ephemeral (nothing persisted)
  --home MODE      ro | overlay-ephemeral | overlay-persist | dir-persist
  --net MODE       host | none
  --display MODE   none | wayland | wayland+x11 (= the box can read the host clipboard)
  --userns MODE    deny (default, nested userns off) | allow (lets the app run its own sandbox)
  --mem SIZE       memory cap (e.g. 8G; 0 = unlimited), applied via systemd user scope
  --tasks N        task count cap (fork bombs)
  --cpu PCT        CPU quota, percent (Linux systemd scope)
  --cpu-time S     per-process CPU time limit in seconds (RLIMIT_CPU; 0 = unlimited)
  --no-limits      disable resource limits for this run
  --device NAME    gpu | gpu-render | snd | nvidia (repeatable)
  --rw PATH        extra writable path (repeatable; cannot unmask a masked path)
  --passthrough P  bind a host directory for real (shared state; mounted before masks)
  --ro PATH        read-only host view (writes don't reach the host; repeatable)
  --rw-cwd         add the current working directory to rw
  --dry-run        print the summary and the backend argv only
  --no-log         do not write the audit log
  --quiet          do not print the summary

profiles: game / agent-gui / browser / productivity / agent / untrusted
built-in defaults + ~/.config/boxpi/profiles/<name>.toml (replaces the whole profile)
per-app patch: ~/.config/boxpi/apps/<key>.toml (additive only, cannot unmask)
named environment: ~/.config/boxpi/envs/<name>.toml (profile + additive grants;
  one persist key <profile>:<name> shared by every command entered in it;
  probe <name> tests the same policy; multi-shell is left to tmux outside boxpi)
boundary definition: docs/boundary.md"
    );
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@%_+=:,./-".contains(&b))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

struct RunArgs {
    profile: String,
    key: Option<String>,
    app: Option<String>,
    /// Set by `boxpi enter <env>`: the env file replaces the per-program app
    /// patch for this run and provides the persist key `<profile>:<env>`.
    env: Option<(String, policy::EnvFile)>,
    ov: Overrides,
    dry_run: bool,
    log: bool,
    quiet: bool,
    command: Vec<OsString>,
}

fn parse_run(args: &[OsString], verb: &str) -> Result<RunArgs, String> {
    let mut profile: Option<String> = None;
    let mut key = None;
    let mut app = None;
    let mut ov = Overrides::default();
    let mut dry_run = false;
    let mut log = true;
    let mut quiet = false;
    let mut i = 0;
    while i < args.len() {
        let s = args[i].to_string_lossy().to_string();
        if s == "--" {
            i += 1;
            break;
        }
        match s.as_str() {
            "--name" | "--key" => {
                i += 1;
                key = Some(
                    args.get(i)
                        .ok_or("--name requires an argument")?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            "--app" => {
                i += 1;
                app = Some(
                    args.get(i)
                        .ok_or("--app requires an argument")?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            "--ephemeral" => ov.ephemeral = true,
            "--passthrough" => {
                i += 1;
                ov.passthrough.push(
                    args.get(i)
                        .ok_or("--passthrough requires an argument")?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            "--ro" => {
                i += 1;
                ov.ro.push(
                    args.get(i)
                        .ok_or("--ro requires an argument")?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            "--rw-cwd" => ov.cwd_rw = true,
            "--dry-run" => dry_run = true,
            "--no-log" => log = false,
            "--quiet" => quiet = true,
            "--home" => {
                i += 1;
                let v = args.get(i).ok_or("--home requires an argument")?.to_string_lossy().to_string();
                ov.home = Some(match v.as_str() {
                    "ro" => HomeMode::Ro,
                    "overlay-ephemeral" => HomeMode::OverlayEphemeral,
                    "overlay-persist" => HomeMode::OverlayPersist,
                    "dir-persist" => HomeMode::DirPersist,
                    _ => return Err(format!("--home: invalid value `{v}`")),
                });
            }
            "--display" => {
                i += 1;
                let v = args.get(i).ok_or("--display requires an argument")?.to_string_lossy().to_string();
                ov.display = Some(match v.as_str() {
                    "none" => policy::Display::Off,
                    "wayland" => policy::Display::Wayland,
                    "wayland+x11" => policy::Display::WaylandX11,
                    _ => return Err(format!("--display: invalid value `{v}`")),
                });
            }
            "--mem" => {
                i += 1;
                ov.mem = Some(
                    args.get(i).ok_or("--mem requires an argument")?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            "--tasks" => {
                i += 1;
                ov.tasks = Some(
                    args.get(i).ok_or("--tasks requires an argument")?
                        .to_string_lossy()
                        .parse()
                        .map_err(|_| "--tasks needs an integer")?,
                );
            }
            "--cpu" => {
                i += 1;
                ov.cpu = Some(
                    args.get(i).ok_or("--cpu requires an argument")?
                        .to_string_lossy()
                        .parse()
                        .map_err(|_| "--cpu needs an integer percentage")?,
                );
            }
            "--cpu-time" => {
                i += 1;
                ov.cpu_time = Some(
                    args.get(i)
                        .ok_or("--cpu-time requires an argument")?
                        .to_string_lossy()
                        .parse()
                        .map_err(|_| "--cpu-time needs an integer number of seconds")?,
                );
            }
            "--no-limits" => ov.no_limits = true,
            "--userns" => {
                i += 1;
                let v = args.get(i).ok_or("--userns requires an argument")?.to_string_lossy().to_string();
                ov.userns = Some(match v.as_str() {
                    "deny" => policy::UsernsMode::Deny,
                    "allow" => policy::UsernsMode::Allow,
                    _ => return Err(format!("--userns: invalid value `{v}`")),
                });
            }
            "--device" => {
                i += 1;
                let v = args.get(i).ok_or("--device requires an argument")?.to_string_lossy().to_string();
                ov.devices.push(match v.as_str() {
                    "gpu" => policy::Device::Gpu,
                    "gpu-render" => policy::Device::GpuRender,
                    "snd" => policy::Device::Snd,
                    "nvidia" => policy::Device::Nvidia,
                    _ => return Err(format!("--device: invalid value `{v}`")),
                });
            }
            "--net" => {
                i += 1;
                let v = args.get(i).ok_or("--net requires an argument")?.to_string_lossy().to_string();
                ov.net = Some(match v.as_str() {
                    "host" => Net::Host,
                    "none" => Net::Off,
                    _ => return Err(format!("--net: invalid value `{v}`")),
                });
            }
            "--rw" => {
                i += 1;
                ov.rw.push(
                    args.get(i)
                        .ok_or("--rw requires an argument")?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            _ if s.starts_with("--") => {
                return Err(format!(
                    "unknown option `{s}`: the command line can only add capability, never relax a mask"
                ))
            }
            _ => {
                if profile.is_none() {
                    profile = Some(s);
                } else {
                    return Err(format!(
                        "unexpected argument `{s}`: the command must come after `--`"
                    ));
                }
            }
        }
        i += 1;
    }
    let command: Vec<OsString> = args[i..].to_vec();
    if command.is_empty() {
        return Err(format!(
            "missing command: boxpi {verb} <profile> -- <command...>"
        ));
    }
    let profile =
        profile.ok_or_else(|| format!("missing profile: boxpi {verb} <profile> -- <command...>"))?;
    Ok(RunArgs { profile, key, app, env: None, ov, dry_run, log, quiet, command })
}

fn program_name(command: &[OsString]) -> String {
    command
        .first()
        .map(|c| {
            PathBuf::from(c)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "cmd".to_string())
        })
        .unwrap_or_else(|| "cmd".to_string())
}

fn default_key(profile: &str, command: &[OsString]) -> String {
    format!("{profile}:{}", state::sanitize(&program_name(command)))
}

fn print_summary(spec: &Spec, compiled: &backend::Compiled, degraded: Option<&str>, env: Option<&str>) {
    let home_label = compiled
        .home_label
        .as_deref()
        .unwrap_or_else(|| spec.home.label());
    let env_prefix = env.map(|e| format!("env={e} ")).unwrap_or_default();
    eprintln!(
        "boxpi: {env_prefix}profile={} key={} home={} display={} dbus={:?} audio={:?} net={:?} seccomp={:?} cache={}",
        spec.profile,
        spec.key,
        home_label,
        spec.display.label(),
        spec.dbus,
        spec.audio,
        spec.net,
        spec.seccomp,
        spec.cache.label()
    );
    eprintln!(
        "boxpi: mask_read={} (dir {} / file {})  mask_exec={}  rw={}  argv={} args",
        spec.mask_read_dirs.len() + spec.mask_read_files.len(),
        spec.mask_read_dirs.len(),
        spec.mask_read_files.len(),
        spec.mask_exec_dirs.len() + spec.mask_exec_files.len() + spec.mask_exec_bins.len(),
        spec.rw.len(),
        compiled.args.len()
    );
    eprintln!(
        "boxpi: rw (host-writable): {}",
        if spec.rw.is_empty() {
            "none".to_string()
        } else {
            spec.rw
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(" ")
        }
    );
    if !spec.auto_rw.is_empty() {
        eprintln!(
            "boxpi: auto rw from cwd (profile={}): {}",
            spec.profile,
            spec.auto_rw
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    if !spec.passthrough.is_empty() {
        eprintln!(
            "boxpi: passthrough (real bind, host-visible): {}",
            spec.passthrough
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    if !spec.ro.is_empty() {
        eprintln!(
            "boxpi: ro (host-read-only view): {}",
            spec.ro
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    if !spec.narrow.is_empty() {
        eprintln!(
            "boxpi: narrow (app-scoped unmask): {}",
            spec.narrow
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    for n in spec.notes() {
        eprintln!("boxpi: {n}");
    }
    if let Some(d) = degraded {
        eprintln!("boxpi: degraded: {d}");
    }
    for n in &compiled.notes {
        if degraded.map(|d| n.contains(d)).unwrap_or(false) {
            continue;
        }
        eprintln!("boxpi: {n}");
    }
}

/// Re-exec ourselves inside a transient systemd user scope carrying the cgroup
/// limits. Doing it *outside* bwrap means the seccomp fd and the overlay mounts
/// are all created inside the scope, and one `systemctl --user` call can audit
/// or kill the whole run.
#[cfg(target_os = "linux")]
fn enter_scope(spec: &Spec, quiet: bool) -> Option<String> {
    if spec.mem_max == 0 && spec.tasks_max == 0 && spec.cpu_quota == 0 {
        return None;
    }
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => return Some(format!("current_exe: {e}")),
    };
    let mut cmd = std::process::Command::new("systemd-run");
    cmd.args(["--user", "--scope", "--collect", "--quiet"]);
    if spec.mem_max > 0 {
        cmd.arg("-p").arg(format!("MemoryMax={}", spec.mem_max));
        // Without this, anonymous pages spill into zram/swap and memory.max is
        // effectively decoration (measured: a 4G allocation succeeds without it).
        cmd.arg("-p").arg("MemorySwapMax=0");
    }
    if spec.tasks_max > 0 {
        cmd.arg("-p").arg(format!("TasksMax={}", spec.tasks_max));
    }
    if spec.cpu_quota > 0 {
        cmd.arg("-p").arg(format!("CPUQuota={}%", spec.cpu_quota));
    }
    cmd.arg("--").arg(&exe);
    cmd.args(std::env::args_os().skip(1));
    cmd.env("BOXPI_SCOPED", "1");
    if !quiet {
        eprintln!("boxpi: resource limits go through a systemd user scope (re-exec {exe:?})");
    }
    let err = cmd.exec();
    Some(format!(
        "systemd-run: {err} (no systemd user manager? disable with --no-limits)"
    ))
}

/// macOS has no systemd user scopes; the seatbelt backend reports the missing
/// cgroup limits as a launch note (never silently).
#[cfg(not(target_os = "linux"))]
fn enter_scope(_spec: &Spec, _quiet: bool) -> Option<String> {
    None
}

/// Start whatever only exists at launch time (dbus proxy), then compile.
/// The returned guard must stay alive for the lifetime of the sandbox.
pub fn compile_with_runtime(
    spec: &Spec,
    dirs: &state::KeyDirs,
) -> Result<(backend::Compiled, Option<portals::Portals>), String> {
    #[allow(unused_mut)]
    let mut guard = None;
    #[allow(unused_mut)]
    let mut rt = backend::Runtime::default();
    // macOS has no xdg-dbus-proxy / portal bus: fail closed (no bus capability)
    // and let the seatbelt backend print the note instead of aborting a profile
    // that merely *asks* for portals.
    #[cfg(not(target_os = "macos"))]
    if spec.dbus == Dbus::Portals {
        let p = portals::start(spec)?;
        rt.dbus_socket = Some(p.socket.clone());
        guard = Some(p);
    }
    let compiled = backend::current().compile(spec, dirs, &rt)?;
    Ok((compiled, guard))
}

/// True foreground terminal fd for this process, if any: an fd whose
/// controlling terminal currently has *our* process group in front. Used to
/// decide whether the sandbox child should inherit the terminal foreground.
#[cfg(target_os = "macos")]
pub fn tty_foreground_fd() -> Option<i32> {
    let me = unsafe { libc::getpgrp() };
    for fd in 0..=2 {
        let pg = unsafe { libc::tcgetpgrp(fd) };
        if pg > 0 && pg == me {
            return Some(fd);
        }
    }
    None
}

/// Restores boxpi's process group as the terminal foreground group when the
/// payload exits. On macOS the payload runs in its own process group (for the
/// watchdog), so boxpi is in the background until this restores it.
#[cfg(target_os = "macos")]
pub struct SavedForeground {
    fd: i32,
    pgid: libc::pid_t,
}

#[cfg(target_os = "macos")]
impl SavedForeground {
    pub fn save() -> Option<Self> {
        let fd = tty_foreground_fd()?;
        Some(Self { fd, pgid: unsafe { libc::getpgrp() } })
    }
}

#[cfg(target_os = "macos")]
impl Drop for SavedForeground {
    fn drop(&mut self) {
        unsafe {
            // boxpi is not the foreground group right now; ignore SIGTTOU
            // around tcsetpgrp so restoring does not stop boxpi.
            let prev = libc::signal(libc::SIGTTOU, libc::SIG_IGN);
            let _ = libc::tcsetpgrp(self.fd, self.pgid);
            libc::signal(libc::SIGTTOU, prev);
        }
    }
}

/// Configure the rlimits applied between fork and exec. Keeping this in one
/// place means `run`, `probe` and the smoke helpers all enforce the same limits,
/// not just the main launch path.
pub fn apply_rlimits(cmd: &mut std::process::Command, spec: &Spec) {
    let (fsize, nofile, cpu_time) = (spec.fsize, spec.nofile, spec.cpu_time);
    #[cfg(target_os = "macos")]
    let nproc = if spec.tasks_max > 0 {
        policy::macos_nproc_limit(spec)
    } else {
        0
    };
    // Only hand the terminal foreground to the payload when boxpi itself is
    // currently in front; a backgrounded `boxpi ... &` must not steal the tty.
    #[cfg(target_os = "macos")]
    let fg_fd = tty_foreground_fd();
    #[cfg(not(target_os = "macos"))]
    #[allow(unused_variables)]
    let nproc: u64 = 0;
    unsafe {
        cmd.pre_exec(move || {
            #[cfg(target_os = "macos")]
            {
                // Put the sandbox tree in its own process group so the parent
                // watchdog can kill a process that ignores/outlives its child.
                let _ = libc::setpgid(0, 0);
                // Give that new group the controlling terminal. Without this,
                // TUI payloads (pi/node setRawMode -> tcsetattr) get SIGTTOU and
                // stop with state T, and tty reads get SIGTTIN.
                if let Some(fd) = fg_fd {
                    let prev = libc::signal(libc::SIGTTOU, libc::SIG_IGN);
                    let _ = libc::tcsetpgrp(fd, libc::getpgrp());
                    libc::signal(libc::SIGTTOU, prev);
                }
            }
            let core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            libc::setrlimit(libc::RLIMIT_CORE, &core);
            if fsize > 0 {
                let r = libc::rlimit { rlim_cur: fsize, rlim_max: fsize };
                libc::setrlimit(libc::RLIMIT_FSIZE, &r);
            }
            if nofile > 0 {
                let r = libc::rlimit { rlim_cur: nofile, rlim_max: nofile };
                libc::setrlimit(libc::RLIMIT_NOFILE, &r);
            }
            if cpu_time > 0 {
                let r = libc::rlimit { rlim_cur: cpu_time, rlim_max: cpu_time };
                libc::setrlimit(libc::RLIMIT_CPU, &r);
            }
            #[cfg(target_os = "macos")]
            if nproc > 0 {
                let r = libc::rlimit { rlim_cur: nproc, rlim_max: nproc };
                libc::setrlimit(libc::RLIMIT_NPROC, &r);
            }
            Ok(())
        });
    }
}

#[cfg(target_os = "macos")]
fn dir_bytes(p: &std::path::Path) -> u64 {
    let mut total = 0u64;
    let Ok(rd) = std::fs::read_dir(p) else { return 0 };
    for e in rd.flatten() {
        let path = e.path();
        match std::fs::symlink_metadata(&path) {
            Ok(md) if md.is_dir() => total = total.saturating_add(dir_bytes(&path)),
            Ok(md) if md.file_type().is_file() => total = total.saturating_add(md.len()),
            _ => {}
        }
    }
    total
}

/// Sum RSS (and return descendant pids) for one process tree using `ps`.
/// macOS has no cgroup, so this is the only portable way to bound total memory.
#[cfg(target_os = "macos")]
fn process_tree_rss(root_pid: u32) -> (u64, Vec<i32>) {
    let Ok(out) = std::process::Command::new("ps")
        .args(["-axo", "pid=,ppid=,rss="])
        .output()
    else {
        return (0, Vec::new());
    };
    let mut children: std::collections::HashMap<u32, Vec<u32>> = std::collections::HashMap::new();
    let mut rss: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut it = line.split_whitespace();
        let (Some(pid), Some(ppid), Some(kb)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        if let (Ok(pid), Ok(ppid), Ok(kb)) = (pid.parse::<u32>(), ppid.parse::<u32>(), kb.parse::<u64>()) {
            children.entry(ppid).or_default().push(pid);
            rss.insert(pid, kb.saturating_mul(1024));
        }
    }
    let mut queue = std::collections::VecDeque::from([root_pid]);
    let mut seen = std::collections::HashSet::new();
    let mut total = 0u64;
    let mut pids = Vec::new();
    while let Some(pid) = queue.pop_front() {
        if !seen.insert(pid) {
            continue;
        }
        total = total.saturating_add(*rss.get(&pid).unwrap_or(&0));
        pids.push(pid as i32);
        if let Some(kids) = children.get(&pid) {
            queue.extend(kids.iter().copied());
        }
    }
    (total, pids)
}

/// Wait for the child while enforcing the sampled macOS fallback for limits
/// that have no kernel per-box mechanism (mem_max, tmpfs_size). Limits with a
/// real rlimit (NPROC/CPU/FSIZE/NOFILE/CORE) are applied in pre_exec instead.
#[cfg(target_os = "macos")]
fn wait_monitored(
    child: &mut std::process::Child,
    spec: &Spec,
    dirs: &state::KeyDirs,
) -> Result<i32, String> {
    let monitor_disk = spec.tmpfs_size > 0;
    let monitor_mem = spec.mem_max > 0;
    if !monitor_disk && !monitor_mem {
        let st = child.wait().map_err(|e| format!("waiting for sandbox: {e}"))?;
        return Ok(st.code().unwrap_or(1));
    }
    let mut last_check = std::time::Instant::now();
    loop {
        if let Some(st) = child.try_wait().map_err(|e| format!("waiting for sandbox: {e}"))? {
            return Ok(st.code().unwrap_or(1));
        }
        if last_check.elapsed() >= std::time::Duration::from_millis(500) {
            last_check = std::time::Instant::now();
            if monitor_mem {
                let (rss, pids) = process_tree_rss(child.id());
                if rss > spec.mem_max {
                    eprintln!(
                        "boxpi: killed sandbox: total RSS {}M exceeded mem_max {}M (sampled watchdog; no cgroup/RLIMIT_AS on macOS)",
                        rss / 1024 / 1024,
                        spec.mem_max / 1024 / 1024
                    );
                    unsafe {
                        libc::kill(-(child.id() as i32), libc::SIGKILL);
                    }
                    for pid in pids {
                        unsafe {
                            libc::kill(pid, libc::SIGKILL);
                        }
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(137);
                }
            }
            if monitor_disk {
                let mut roots = vec![dirs.root.join("tmp")];
                if spec.home == HomeMode::OverlayEphemeral {
                    roots.push(dirs.root.join("ephemeral-home"));
                }
                let used: u64 = roots.iter().map(|p| dir_bytes(p)).sum();
                if used > spec.tmpfs_size {
                    eprintln!(
                        "boxpi: killed sandbox: private tmp/ephemeral HOME {}M exceeded tmpfs_size {}M (sampled watchdog; no quota on macOS)",
                        used / 1024 / 1024,
                        spec.tmpfs_size / 1024 / 1024
                    );
                    unsafe {
                        libc::kill(-(child.id() as i32), libc::SIGKILL);
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(137);
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[cfg(not(target_os = "macos"))]
fn wait_monitored(
    child: &mut std::process::Child,
    _spec: &Spec,
    _dirs: &state::KeyDirs,
) -> Result<i32, String> {
    let st = child.wait().map_err(|e| format!("waiting for sandbox: {e}"))?;
    Ok(st.code().unwrap_or(1))
}

fn cmd_run(args: &[OsString]) -> Result<i32, String> {
    run_command(args, false)
}

fn cmd_learn(args: &[OsString]) -> Result<i32, String> {
    run_command(args, true)
}

struct CreateArgs {
    profile: String,
    name: String,
    from_app: Option<String>,
    force: bool,
    rw: Vec<String>,
    ro: Vec<String>,
}

fn parse_create(args: &[OsString]) -> Result<CreateArgs, String> {
    let mut profile = None;
    let mut name = None;
    let mut from_app = None;
    let mut force = false;
    let mut rw = Vec::new();
    let mut ro = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let s = args[i].to_string_lossy().to_string();
        match s.as_str() {
            "--name" => {
                i += 1;
                name = Some(
                    args.get(i)
                        .ok_or("--name requires an argument")?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            "--from-app" => {
                i += 1;
                from_app = Some(
                    args.get(i)
                        .ok_or("--from-app requires an argument")?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            "--rw" => {
                i += 1;
                rw.push(
                    args.get(i)
                        .ok_or("--rw requires an argument")?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            "--ro" => {
                i += 1;
                ro.push(
                    args.get(i)
                        .ok_or("--ro requires an argument")?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            "--force" => force = true,
            _ if s.starts_with("--") => {
                return Err(format!("unknown option `{s}` for create"));
            }
            _ => {
                if profile.is_none() {
                    profile = Some(s);
                } else {
                    return Err(format!("unexpected argument `{s}` for create"));
                }
            }
        }
        i += 1;
    }
    let profile = profile.ok_or(
        "usage: boxpi create <profile> --name <env> [--from-app NAME] [--rw PATH] [--ro PATH] [--force]",
    )?;
    let name = name.ok_or(
        "usage: boxpi create <profile> --name <env> [--from-app NAME] [--rw PATH] [--ro PATH] [--force]",
    )?;
    Ok(CreateArgs { profile, name, from_app, force, rw, ro })
}

fn cmd_create(args: &[OsString]) -> Result<i32, String> {
    let ca = parse_create(args)?;
    if !policy::env_name_ok(&ca.name) {
        return Err(format!(
            "invalid environment name `{}` (allowed: ASCII letters/digits, `-`, `_`, `.`, max 64 chars)",
            ca.name
        ));
    }
    // Fail closed early: the profile must exist before we write a file naming it.
    let _ = policy::load_profile(&ca.profile)?;
    let path = policy::env_path(&ca.name);
    if path.exists() && !ca.force {
        return Err(format!(
            "environment `{}` already exists at {} (pass --force to overwrite)",
            ca.name,
            path.display()
        ));
    }
    let mut env = if let Some(app_name) = &ca.from_app {
        let app = policy::load_app(app_name)?
            .ok_or_else(|| format!("apps/{app_name}.toml not found"))?;
        if !app.profile.is_empty() && app.profile != ca.profile {
            return Err(format!(
                "apps/{app_name}.toml was reviewed against profile `{}` but creating an environment for `{}`; \
                 switching profiles means switching security posture -- edit the app file explicitly",
                app.profile, ca.profile
            ));
        }
        policy::EnvFile::from_app(&ca.profile, &app)
    } else {
        policy::EnvFile { profile: ca.profile.clone(), ..Default::default() }
    };
    for p in ca.rw {
        if !env.rw.contains(&p) {
            env.rw.push(p);
        }
    }
    for p in ca.ro {
        if !env.ro.contains(&p) {
            env.ro.push(p);
        }
    }
    let written = policy::write_env(&ca.name, &env)?;
    println!("created {}", written.display());
    println!(
        "  profile={} key={} (persist key shared by all commands in this environment)",
        ca.profile,
        policy::env_key(&ca.profile, &ca.name)
    );
    println!("note: `boxpi enter` does not auto-grant the current directory (a `~` shell must not widen the box).");
    println!("      add workspace dirs explicitly, e.g. rw = [\"~/projects\"], or pass `--rw PATH` above.");
    println!("next:  edit {} if needed, then `boxpi probe {}` / `boxpi enter {}`", written.display(), ca.name, ca.name);
    Ok(0)
}

struct EnterArgs {
    name: String,
    rw: Vec<String>,
    ro: Vec<String>,
    cwd_rw: bool,
    no_rc: bool,
    dry_run: bool,
    log: bool,
    quiet: bool,
    command: Vec<OsString>,
}

fn parse_enter(args: &[OsString]) -> Result<EnterArgs, String> {
    let mut name = None;
    let mut rw = Vec::new();
    let mut ro = Vec::new();
    let mut cwd_rw = false;
    let mut no_rc = false;
    let mut dry_run = false;
    let mut log = true;
    let mut quiet = false;
    let mut command = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let s = args[i].to_string_lossy().to_string();
        if s == "--" {
            command = args[i + 1..].to_vec();
            if command.is_empty() {
                return Err("missing command after `--`".into());
            }
            break;
        }
        match s.as_str() {
            "--rw" => {
                i += 1;
                rw.push(
                    args.get(i)
                        .ok_or("--rw requires an argument")?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            "--ro" => {
                i += 1;
                ro.push(
                    args.get(i)
                        .ok_or("--ro requires an argument")?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            "--cwd-rw" => cwd_rw = true,
            "--no-rc" => no_rc = true,
            "--dry-run" => dry_run = true,
            "--no-log" => log = false,
            "--quiet" => quiet = true,
            _ if s.starts_with("--") => {
                return Err(format!(
                    "unknown option `{s}` for enter: the environment file is the policy; the command line can only add --rw/--ro/--cwd-rw"
                ));
            }
            _ => {
                if name.is_none() {
                    name = Some(s);
                } else {
                    return Err(format!(
                        "unexpected argument `{s}`: options and the env name come before `--`"
                    ));
                }
            }
        }
        i += 1;
    }
    let name = name.ok_or(
        "usage: boxpi enter <env> [--rw PATH] [--ro PATH] [--cwd-rw] [--no-rc] [--dry-run] [--quiet] [--no-log] [-- <command...>]",
    )?;
    Ok(EnterArgs { name, rw, ro, cwd_rw, no_rc, dry_run, log, quiet, command })
}

fn default_shell_command(no_rc: bool) -> Vec<OsString> {
    let shell = std::env::var_os("SHELL")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| OsString::from("/bin/sh"));
    if !no_rc {
        return vec![shell, OsString::from("-l")];
    }
    // Opt-out for host rc files that assume host-only paths: clean interactive.
    let name = PathBuf::from(&shell)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    let mut cmd = vec![shell];
    match name.as_str() {
        "zsh" => cmd.push(OsString::from("-f")),
        "bash" => {
            cmd.push(OsString::from("--noprofile"));
            cmd.push(OsString::from("--norc"));
        }
        "fish" => cmd.push(OsString::from("--no-config")),
        _ => {}
    }
    cmd
}

fn cmd_enter(args: &[OsString]) -> Result<i32, String> {
    let ea = parse_enter(args)?;
    let env = policy::load_env(&ea.name)?.ok_or_else(|| {
        format!(
            "unknown environment `{}` (create one with: boxpi create <profile> --name {})",
            ea.name, ea.name
        )
    })?;
    // Validate the posture before compiling anything.
    let _ = policy::load_profile(&env.profile)?;
    let command = if ea.command.is_empty() {
        default_shell_command(ea.no_rc)
    } else {
        ea.command
    };
    let ov = Overrides {
        rw: ea.rw,
        ro: ea.ro,
        cwd_rw: ea.cwd_rw,
        no_cwd_rw: !ea.cwd_rw,
        ..Default::default()
    };
    let ra = RunArgs {
        profile: env.profile.clone(),
        key: Some(policy::env_key(&env.profile, &ea.name)),
        app: None,
        env: Some((ea.name, env)),
        ov,
        dry_run: ea.dry_run,
        log: ea.log,
        quiet: ea.quiet,
        command,
    };
    run_parsed(ra, false)
}

fn run_command(args: &[OsString], learn_mode: bool) -> Result<i32, String> {
    let ra = parse_run(args, if learn_mode { "learn" } else { "run" })?;
    run_parsed(ra, learn_mode)
}

fn run_parsed(ra: RunArgs, learn_mode: bool) -> Result<i32, String> {
    // Idempotent: calling boxpi again from inside the box (a shell alias, or an
    // agent invoking pi which invokes boxpi) must not stack a second sandbox --
    // just pass through, otherwise "box inside a box" fails for no visible reason.
    if std::env::var_os("BOXPI_INSIDE").is_some() {
        eprintln!("boxpi: already inside a box (BOXPI_INSIDE=1), executing directly without nesting");
        use std::os::unix::process::CommandExt;
        let e = std::process::Command::new(&ra.command[0])
            .args(&ra.command[1..])
            .exec();
        return Err(format!("exec {:?}: {e}", ra.command[0]));
    }
    let profile = policy::load_profile(&ra.profile)?;
    let key = ra
        .key
        .clone()
        .unwrap_or_else(|| default_key(&ra.profile, &ra.command));
    let (app, app_name, env_name): (Option<policy::AppOverride>, String, Option<String>) =
        if let Some((name, env)) = &ra.env {
            // Named environment: env grants ARE the policy patch. Program-name
            // `apps/*.toml` patches do not layer onto an entered environment; the
            // env file is the reviewable capability set for every child command.
            if !env.note.trim().is_empty() && !ra.quiet {
                eprintln!("boxpi: envs/{name}.toml -> {}", env.note.trim());
            }
            (Some(env.grants()), name.clone(), Some(name.clone()))
        } else {
            // The app patch is looked up by *program name* (apps/pi.toml), not by persist key
            let app_name = ra.app.clone().unwrap_or_else(|| program_name(&ra.command));
            let app = policy::load_app(&app_name)?;
            if let Some(a) = &app {
                if !a.note.trim().is_empty() && !ra.quiet {
                    eprintln!("boxpi: apps/{app_name}.toml -> {}", a.note.trim());
                }
                if !a.profile.is_empty() && a.profile != ra.profile {
                    return Err(format!(
                        "apps/{app_name}.toml was reviewed against profile `{}` but you are running `{}`; \
                         switching profiles means switching security posture -- edit the app file explicitly",
                        a.profile, ra.profile
                    ));
                }
            }
            (app, app_name, None)
        };
    let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    #[allow(unused_mut)]
    let mut spec = policy::resolve(
        &ra.profile,
        &profile,
        app.as_ref(),
        &key,
        ra.command.clone(),
        cwd,
        &ra.ov,
    )?;

    // Resource limits: re-exec the whole of boxpi inside a transient systemd user scope first
    if !ra.dry_run && std::env::var_os("BOXPI_SCOPED").is_none() {
        if let Some(err) = enter_scope(&spec, ra.quiet) {
            return Err(err);
        }
    }

    let dirs = state::ensure_key_dirs(&spec.key).map_err(|e| format!("state dir: {e}"))?;
    // macOS maps overlay-ephemeral to a per-key scratch HOME/TMPDIR, so it must
    // be serialised like a persistent key (a concurrent run would wipe it).
    let needs_lock = spec.home.is_persistent()
        || (cfg!(target_os = "macos") && spec.home == HomeMode::OverlayEphemeral);
    let _lock = if needs_lock {
        Some(state::lock(&spec.key)?)
    } else {
        None
    };

    #[allow(unused_mut)]
    let mut degraded: Option<String> = None;
    #[cfg(target_os = "linux")]
    if spec.home == HomeMode::OverlayPersist
        && !backend::bwrap::overlay_works(&spec.host_home, &dirs.upper, &dirs.work)
    {
        spec.home = HomeMode::DirPersist;
        degraded = Some("overlay unavailable (see: boxpi doctor) -> fell back to dir-persist".into());
    }

    let upper_before = if spec.home == HomeMode::OverlayPersist {
        state::upper_files(&dirs.upper)
    } else {
        0
    };
    #[cfg(not(target_os = "macos"))]
    let learn_upper_before = if learn_mode && spec.home == HomeMode::OverlayPersist {
        Some(state::upper_snapshot(&dirs.upper))
    } else {
        None
    };
    let (compiled, _portals_guard) = compile_with_runtime(&spec, &dirs)?;
    let effective_home = compiled
        .home_label
        .clone()
        .unwrap_or_else(|| spec.home.label().to_string());
    if !ra.quiet {
        print_summary(&spec, &compiled, degraded.as_deref(), env_name.as_deref());
    }
    if ra.dry_run {
        for line in compiled.argv_strings() {
            println!("{}", shell_quote(&line));
        }
        compiled.cleanup();
        return Ok(0);
    }

    // ---- learn: observe under the *unchanged* policy ----------------------
    #[cfg(target_os = "macos")]
    let learn_private_home = if learn_mode {
        let p = if spec.home == HomeMode::OverlayEphemeral {
            dirs.root.join("ephemeral-home")
        } else {
            dirs.apphome.clone()
        };
        Some((p.clone(), learn::snapshot_home(&p)))
    } else {
        None
    };
    #[cfg(target_os = "macos")]
    let deny_trace = if learn_mode {
        match learn::MacDenyTrace::start() {
            Ok(t) => Some(t),
            Err(e) => {
                eprintln!("boxpi learn: Seatbelt denial trace unavailable: {e}");
                None
            }
        }
    } else {
        None
    };

    // fds were parked (fixed number, CLOEXEC cleared) during compile
    #[cfg(target_os = "macos")]
    let fg_guard = SavedForeground::save();
    let mut child = std::process::Command::new(&compiled.program);
    if compiled.clear_env {
        child.env_clear();
    }
    child.args(&compiled.args);
    apply_rlimits(&mut child, &spec);
    let mut child = match child.spawn() {
        Ok(c) => c,
        Err(e) => {
            compiled.cleanup();
            return Err(format!("starting {}: {e}", compiled.program.display()));
        }
    };
    #[cfg(target_os = "macos")]
    let pid_sampler = if learn_mode {
        Some(learn::PidSampler::start(child.id() as i32))
    } else {
        None
    };
    let code = match wait_monitored(&mut child, &spec, &dirs) {
        Ok(code) => code,
        Err(e) => {
            compiled.cleanup();
            return Err(e);
        }
    };
    #[cfg(target_os = "macos")]
    drop(fg_guard);
    #[cfg(target_os = "macos")]
    let learn_trace = if learn_mode {
        let pids = pid_sampler.map(|s| s.stop()).unwrap_or_default();
        let lines = deny_trace.map(|t| t.stop()).unwrap_or_default();
        let denials = learn::parse_denials(&lines, &pids);
        // Snapshot the private HOME before cleanup() wipes ephemeral-home.
        let mut shadows = Vec::new();
        if let Some((ph, before)) = learn_private_home {
            if matches!(effective_home.as_str(), "dir-persist" | "ephemeral-home") {
                let after = learn::snapshot_home(&ph);
                shadows = learn::shadows_after(&spec.host_home, &before, &after, &spec);
            }
        }
        Some((denials, pids.len(), shadows))
    } else {
        None
    };
    #[cfg(not(target_os = "macos"))]
    let learn_trace: Option<(Vec<learn::Denial>, usize, Vec<learn::Shadow>)> = if learn_mode {
        Some((Vec::new(), 0, Vec::new()))
    } else {
        None
    };
    compiled.cleanup();

    // Turn "your state silently went into the upper" into a visible hint.
    if effective_home == "overlay-persist" {
        let after = state::upper_files(&dirs.upper);
        let delta = after.saturating_sub(upper_before);
        if delta > 0 && !ra.quiet {
            let top = state::upper_top(&dirs.upper, 3);
            let dirs_txt = top
                .iter()
                .map(|(k, n)| format!("~/{k} ({n})"))
                .collect::<Vec<_>>()
                .join("  ");
            eprintln!(
                "boxpi: {delta} file(s) went into the overlay upper (now {after}) -- the host cannot see them"
            );
            eprintln!("boxpi:   mostly under: {dirs_txt}");
            if let Some((first, _)) = top.first() {
                let base = first.split('/').next().unwrap_or("");
                if !base.is_empty() {
                    let hint = match &env_name {
                        Some(e) => format!("envs/{e}.toml"),
                        None => "apps/<key>.toml".to_string(),
                    };
                    eprintln!(
                        "boxpi:   to write them back into the real directory: --passthrough ~/{base}  or add it to {hint}"
                    );
                }
            }
        }
    }

    if ra.log {
        let entry = state::LogEntry {
            ts: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            profile: &spec.profile,
            key: &spec.key,
            home: &effective_home,
            display: spec.display.label(),
            dbus: &format!("{:?}", spec.dbus),
            net: &format!("{:?}", spec.net),
            seccomp: &format!("{:?}", spec.seccomp),
            cache: spec.cache.label(),
            degraded: degraded.as_deref().or_else(|| {
                compiled
                    .notes
                    .iter()
                    .find(|n| n.starts_with("degraded:"))
                    .map(|s| s.as_str())
            }),
            argv: compiled.argv_strings(),
            exit_code: Some(code),
            cwd: spec.cwd.display().to_string(),
        };
        if let Err(e) = state::write_log(&entry) {
            eprintln!("boxpi: failed to write the audit log: {e}");
        }
    }

    if let Some((denials, pids_seen, shadows)) = learn_trace {
        let mut report = learn::analyze(&spec, &denials);
        report.denials_seen = denials.len();
        report.pids_seen = pids_seen;
        report.shadows = shadows;
        #[cfg(not(target_os = "macos"))]
        if effective_home == "overlay-persist" {
            if let Some(before) = &learn_upper_before {
                let after = state::upper_snapshot(&dirs.upper);
                report.upper_writes = state::upper_top_diff(before, &after, 8);
            }
        }
        learn::print_report(&report, &app_name, &spec.profile, code);
    }
    Ok(code)
}

fn cmd_du() -> Result<i32, String> {
    let rows = state::du().map_err(|e| e.to_string())?;
    if rows.is_empty() {
        println!("(empty)");
        return Ok(0);
    }
    let total: u64 = rows.iter().map(|(_, s)| *s).sum();
    for (k, s) in &rows {
        println!("{:>10}  {}", human(*s), k);
    }
    println!("{:>10}  TOTAL", human(total));
    Ok(0)
}

fn human(n: u64) -> String {
    const U: [&str; 5] = ["B", "K", "M", "G", "T"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1}{}", U[i])
}

fn cmd_forget(args: &[OsString]) -> Result<i32, String> {
    let key = args
        .first()
        .map(|s| s.to_string_lossy().to_string())
        .ok_or("usage: boxpi forget <key>")?;
    let p = state::forget(&key).map_err(|e| e.to_string())?;
    println!("deleted {}", p.display());
    Ok(0)
}
