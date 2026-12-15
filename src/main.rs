use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;

mod backend;
mod doctor;
mod envs;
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
  boxpi probe [<profile>] [--name K]             boundary self-test (red/green table)
  boxpi doctor                                   dependency / capability probe
  boxpi du                                       size of every persist key
  boxpi forget <key>                             delete a key's upper/home

run options:
  --name K         persist key (default: basename of the command)
  --app NAME       apply compatibility patch apps/NAME.toml (default: basename of the command)
  --ephemeral      force overlay-ephemeral (nothing persisted)
  --home MODE      ro | overlay-ephemeral | overlay-persist | dir-persist
  --net MODE       host | none
  --display MODE   none | wayland | wayland+x11 (= the box can read the host clipboard)
  --userns MODE    deny (default, nested userns off) | allow (lets the app run its own sandbox)
  --mem SIZE       memory cap (e.g. 8G; 0 = unlimited), applied via systemd user scope
  --tasks N        task count cap (fork bombs)
  --cpu PCT        CPU quota, percent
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
    ov: Overrides,
    dry_run: bool,
    log: bool,
    quiet: bool,
    command: Vec<OsString>,
}

fn parse_run(args: &[OsString]) -> Result<RunArgs, String> {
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
        return Err("missing command: boxpi run <profile> -- <command...>".into());
    }
    let profile = profile.ok_or("missing profile: boxpi run <profile> -- <command...>")?;
    Ok(RunArgs { profile, key, app, ov, dry_run, log, quiet, command })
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

fn print_summary(spec: &Spec, compiled: &backend::Compiled, degraded: Option<&str>) {
    let home_label = compiled
        .home_label
        .as_deref()
        .unwrap_or_else(|| spec.home.label());
    eprintln!(
        "boxpi: profile={} key={} home={} display={} dbus={:?} audio={:?} net={:?} seccomp={:?} cache={}",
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
fn enter_scope(spec: &Spec) -> Option<String> {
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
    eprintln!("boxpi: resource limits go through a systemd user scope (re-exec {exe:?})");
    let err = cmd.exec();
    Some(format!(
        "systemd-run: {err} (no systemd user manager? disable with --no-limits)"
    ))
}

/// macOS has no systemd user scopes; the seatbelt backend reports the missing
/// cgroup limits as a launch note (never silently).
#[cfg(not(target_os = "linux"))]
fn enter_scope(_spec: &Spec) -> Option<String> {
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

fn cmd_run(args: &[OsString]) -> Result<i32, String> {
    let ra = parse_run(args)?;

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
        if let Some(err) = enter_scope(&spec) {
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
    let (compiled, _portals_guard) = compile_with_runtime(&spec, &dirs)?;
    let effective_home = compiled
        .home_label
        .clone()
        .unwrap_or_else(|| spec.home.label().to_string());
    if !ra.quiet {
        print_summary(&spec, &compiled, degraded.as_deref());
    }
    if ra.dry_run {
        for line in compiled.argv_strings() {
            println!("{}", shell_quote(&line));
        }
        compiled.cleanup();
        return Ok(0);
    }

    // fds were parked (fixed number, CLOEXEC cleared) during compile
    let mut child = std::process::Command::new(&compiled.program);
    if compiled.clear_env {
        child.env_clear();
    }
    child.args(&compiled.args);
    let (fsize, nofile) = (spec.fsize, spec.nofile);
    unsafe {
        child.pre_exec(move || {
            let core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            libc::setrlimit(libc::RLIMIT_CORE, &core);
            if fsize > 0 {
                let r = libc::rlimit { rlim_cur: fsize, rlim_max: fsize };
                libc::setrlimit(libc::RLIMIT_FSIZE, &r);
            }
            if nofile > 0 {
                let soft = libc::rlimit { rlim_cur: nofile, rlim_max: nofile };
                libc::setrlimit(libc::RLIMIT_NOFILE, &soft);
            }
            Ok(())
        });
    }
    let status = match child.status() {
        Ok(s) => s,
        Err(e) => {
            compiled.cleanup();
            return Err(format!("starting {}: {e}", compiled.program.display()));
        }
    };
    let code = status.code().unwrap_or(1);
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
                    eprintln!(
                        "boxpi:   to write them back into the real directory: --passthrough ~/{base}  or add it to apps/<key>.toml"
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
