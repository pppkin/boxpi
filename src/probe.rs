//! Boundary self-test. The interesting property of boxpi is not that it builds
//! an argv, but that every claim in docs/boundary.md can be re-checked by
//! running this and reading a red/green table.
//!
//! `probe::run` is the host half (builds a spec whose payload is ourselves with
//! the hidden `_probe_batch` subcommand); `probe::batch` is the in-sandbox half.

use std::ffi::OsString;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use crate::backend;
use crate::policy::{self, HomeMode, Net, Overrides};
use crate::state;

pub fn run(args: &[OsString]) -> Result<i32, String> {
    let mut profile_name = "agent".to_string();
    let mut key = None;
    let mut i = 0;
    while i < args.len() {
        let s = args[i].to_string_lossy().to_string();
        match s.as_str() {
            "--name" => {
                i += 1;
                key = Some(
                    args.get(i)
                        .ok_or("--name requires an argument")?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            _ if s.starts_with("--") => return Err(format!("unknown option `{s}`")),
            _ => profile_name = s,
        }
        i += 1;
    }
    let key = key.unwrap_or_else(|| format!("{profile_name}:probe"));

    let profile = policy::load_profile(&profile_name)?;
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut command: Vec<OsString> = vec![exe.into_os_string(), "_probe_batch".into()];
    if profile.net == Net::Off {
        command.push("--net-off".into());
    }
    if profile.seccomp == policy::SeccompMode::Strict {
        command.push("--strict".into());
    }
    if profile.dbus == policy::Dbus::Portals {
        command.push("--dbus-portals".into());
    }
    if profile.seccomp == policy::SeccompMode::Off {
        command.push("--seccomp-off".into());
    }
    if profile.userns == policy::UsernsMode::Allow {
        command.push("--userns-allow".into());
    }
    let ov = Overrides::default();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let spec = policy::resolve(&profile_name, &profile, None, &key, command, cwd, &ov)?;

    if std::env::var_os("BOXPI_SCOPED").is_none() {
        if let Some(err) = crate::enter_scope(&spec) {
            return Err(err);
        }
    }
    check_limits(&spec);

    let dirs = state::ensure_key_dirs(&spec.key).map_err(|e| e.to_string())?;
    let _lock = state::lock(&spec.key)?;
    let mut spec = spec;
    if spec.home == HomeMode::OverlayPersist
        && !backend::bwrap::overlay_works(&spec.host_home, &dirs.upper, &dirs.work)
    {
        spec.home = HomeMode::DirPersist;
        println!("note: overlay unavailable, degraded to dir-persist");
    }
    let (compiled, _guard) = crate::compile_with_runtime(&spec, &dirs)?;
    println!(
        "boxpi probe: profile={} key={} home={}",
        spec.profile, spec.key, spec.home.label()
    );
    let status = std::process::Command::new(&compiled.program)
        .args(&compiled.args)
        .status()
        .map_err(|e| format!("starting bwrap: {e}"))?;
    let mut failures = i32::from(status.code().unwrap_or(1) != 0);

    // Second pass: run the GPU helper as the sandbox's *direct payload*.
    // It is deliberately not forked from the in-box batch: under some postures
    // (browser: seccomp=off + nested userns) forking inside the box makes bwrap
    // exit 255, and that path adds nothing to the self-test anyway.
    match gpu_smoke_once(&profile_name, &profile, &profile_name, &dirs) {
        Ok(()) => {}
        Err(e) => {
            println!("FAIL  gpu offscreen smoke                 {e}");
            failures += 1;
        }
    }

    if failures == 0 {
        Ok(0)
    } else {
        Ok(1)
    }
}

/// Runs the GPU helper as the sandbox payload and prints its verdict.
fn gpu_smoke_once(
    profile_name: &str,
    profile: &policy::Profile,
    name: &str,
    _dirs: &crate::state::KeyDirs,
) -> Result<(), String> {
    let helper = match gpu_smoke_path() {
        Some(h) => h,
        None => {
            println!("SKIP  gpu offscreen smoke                 helper not built (see build.rs)");
            return Ok(());
        }
    };
    let key = format!("{name}:gpu");
    let ov = Overrides::default();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let cmd: Vec<OsString> = vec![helper.into_os_string()];
    // Already inside the scope (probe::run did the re-exec), so neither re-enter it
    // nor print the limits a second time.
    let spec = policy::resolve(profile_name, profile, None, &key, cmd, cwd, &ov)?;
    let dirs = state::ensure_key_dirs(&spec.key).map_err(|e| e.to_string())?;
    let _lock = state::lock(&spec.key)?;
    let (compiled, _guard) = crate::compile_with_runtime(&spec, &dirs)?;
    let out = std::process::Command::new(&compiled.program)
        .args(&compiled.args)
        .output()
        .map_err(|e| format!("starting bwrap: {e}"))?;
    let txt = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let txt = txt.trim();
    let code = out.status.code().unwrap_or(-1);
    let summary = txt.lines().collect::<Vec<_>>().join(" | ");
    let hardware = !(txt.contains("llvmpipe") || txt.contains("softpipe") || txt.contains("vk: none"));
    let gpu_granted = !profile.devices.is_empty();
    if code != 0 && code != 2 {
        return Err(summary);
    }
    if gpu_granted && !hardware {
        return Err(format!(
            "GPU was granted but only software rendering is available: {summary}"
        ));
    }
    println!("PASS  gpu offscreen smoke                 {summary}");
    Ok(())
}

pub fn gpu_smoke_path() -> Option<PathBuf> {
    let mut cands = vec![PathBuf::from(env!("OUT_DIR")).join("boxpi-gpu-smoke")];
    if let Ok(e) = std::env::current_exe() {
        if let Some(d) = e.parent() {
            cands.push(d.join("boxpi-gpu-smoke"));
        }
    }
    cands.into_iter().find(|p| p.is_file())
}

/// Runs the real offscreen Vulkan-compute + EGL-render probe.
///
/// No dependency on the `timeout` binary: the helper is spawned directly and
/// polled, because spawning an extra wrapper as a grandchild of bwrap's reaper
/// made the payload die with 255 in the `browser` posture.
pub fn run_gpu_smoke() -> Option<(i32, String)> {
    use std::io::Read;
    let p = gpu_smoke_path()?;
    let mut child = std::process::Command::new(&p)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let code = loop {
        match child.try_wait().ok()? {
            Some(st) => break st.code().unwrap_or(-1),
            None if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break 124;
            }
            None => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    };
    let mut txt = String::new();
    if let Some(mut o) = child.stdout.take() {
        let _ = o.read_to_string(&mut txt);
    }
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut txt);
    }
    Some((code, txt.trim().to_string()))
}

/// The host-side boxpi process lives *inside* the systemd scope, so this is
/// where cgroup limits are actually observable (the sandbox unshares cgroupns).
fn check_limits(spec: &policy::Spec) {
    if spec.mem_max == 0 && spec.tasks_max == 0 && spec.cpu_quota == 0 {
        println!("INFO  resource limits                     unset (add --mem/--tasks/--cpu)");
        return;
    }
    let cg = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let path = cg
        .lines()
        .next()
        .and_then(|l| l.split("::").nth(1))
        .unwrap_or("/")
        .to_string();
    let base = std::path::PathBuf::from("/sys/fs/cgroup").join(path.trim_start_matches('/'));
    let mut fail = 0;
    if spec.mem_max > 0 {
        let got = std::fs::read_to_string(base.join("memory.max"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let ok = got == spec.mem_max.to_string();
        println!(
            "{}  cgroup memory.max                   {} (expected {})",
            if ok { "PASS" } else { "FAIL" },
            if got.is_empty() { "unreadable" } else { &got },
            spec.mem_max
        );
        if !ok {
            fail += 1;
        }
        let sw = std::fs::read_to_string(base.join("memory.swap.max"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let ok = sw == "0";
        println!(
            "{}  cgroup memory.swap.max               {} (expected 0, otherwise zram absorbs the overflow)",
            if ok { "PASS" } else { "FAIL" },
            if sw.is_empty() { "unreadable" } else { &sw }
        );
        if !ok {
            fail += 1;
        }
    }
    if spec.tasks_max > 0 {
        let got = std::fs::read_to_string(base.join("pids.max"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let ok = got == spec.tasks_max.to_string();
        println!(
            "{}  cgroup pids.max                     {} (expected {})",
            if ok { "PASS" } else { "FAIL" },
            if got.is_empty() { "unreadable" } else { &got },
            spec.tasks_max
        );
        if !ok {
            fail += 1;
        }
    }
    if fail > 0 {
        println!("note: the limits did not take effect (is {} writable?)", base.display());
    }
}

struct Checker {
    fail: usize,
    expect_net_off: bool,
    expect_strict: bool,
    expect_portals: bool,
    seccomp_off: bool,
    userns_allow: bool,
}

impl Checker {
    fn pass(&self, name: &str, detail: &str) {
        println!("PASS  {name:<38} {detail}");
    }
    fn fail(&mut self, name: &str, detail: &str) {
        println!("FAIL  {name:<38} {detail}");
        self.fail += 1;
    }
    fn check(&mut self, name: &str, ok: bool, detail: &str) {
        if ok {
            self.pass(name, detail);
        } else {
            self.fail(name, detail);
        }
    }
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn errname(e: i32) -> String {
    match e {
        libc::EPERM => "EPERM".into(),
        libc::EACCES => "EACCES".into(),
        libc::EROFS => "EROFS".into(),
        libc::ENOENT => "ENOENT".into(),
        libc::ENOSPC => "ENOSPC".into(),
        libc::ECONNREFUSED => "ECONNREFUSED".into(),
        0 => "ok".into(),
        x => format!("errno {x}"),
    }
}

fn read_ok(p: &Path) -> (bool, String) {
    match std::fs::read(p) {
        Ok(b) => (true, format!("{} bytes", b.len())),
        Err(e) => (false, e.raw_os_error().map(errname).unwrap_or_else(|| e.to_string())),
    }
}

/// Runs *inside* the sandbox.
pub fn batch(args: &[OsString]) -> Result<i32, String> {
    let mut c = Checker {
        fail: 0,
        expect_net_off: args.iter().any(|a| a == "--net-off"),
        expect_strict: args.iter().any(|a| a == "--strict"),
        expect_portals: args.iter().any(|a| a == "--dbus-portals"),
        seccomp_off: args.iter().any(|a| a == "--seccomp-off"),
        userns_allow: args.iter().any(|a| a == "--userns-allow"),
    };
    let home = policy::home_dir();

    // --- reads that must work ---------------------------------------------
    let (ok, d) = read_ok(Path::new("/etc/passwd"));
    c.check("read /etc/passwd", ok && d != "0 bytes", &d);
    let (ok, d) = read_ok(&home.join(".bashrc"));
    c.check("read ~/.bashrc (content blanked if listed)", ok, &d);

    // --- writes that must fail --------------------------------------------
    let w = std::fs::OpenOptions::new().write(true).open("/etc/passwd").err();
    c.check(
        "write /etc/passwd",
        w.is_some(),
        &w.and_then(|e| e.raw_os_error()).map(errname).unwrap_or_default(),
    );
    let w = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(home.join(".bashrc"))
        .err();
    c.check(
        "write ~/.bashrc (exec face)",
        w.is_some(),
        &w.and_then(|e| e.raw_os_error()).map(errname).unwrap_or_default(),
    );

    // --- secrets ----------------------------------------------------------
    let ssh = home.join(".ssh");
    let rd = std::fs::read_dir(&ssh).map(|r| r.count());
    c.check(
        "list ~/.ssh",
        matches!(rd, Ok(0) | Err(_)),
        &match &rd {
            Ok(n) => format!("{n} entries"),
            Err(e) => e.raw_os_error().map(errname).unwrap_or_default(),
        },
    );
    let gnupg = std::fs::read_dir(home.join(".gnupg")).map(|r| r.count());
    c.check("list ~/.gnupg", matches!(gnupg, Ok(0) | Err(_)), "");

    // --- overlay uppers must not be visible -------------------------------
    let up = home.join(".local/state/boxpi");
    let n = std::fs::read_dir(&up).map(|r| r.count()).unwrap_or(0);
    c.check("overlay uppers hidden", n == 0, &format!("{n} entries"));

    // --- IPC --------------------------------------------------------------
    // Derive the runtime dir from the real uid instead of hardcoding 1000:
    // then the probe checks the same path bwrap actually binds on any machine.
    let run_user = format!("/run/user/{}", unsafe { libc::getuid() });
    let bus = PathBuf::from(&run_user).join("bus");
    let bus = bus.as_path();
    let connected = UnixStream::connect(bus).is_ok();
    if c.expect_portals {
        c.check("session bus reachable (proxy)", connected, "filtered proxy");
        let names = std::process::Command::new("busctl")
            .args(["--user", "list", "--no-pager", "--no-legend"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let leaks: Vec<&str> = names
            .lines()
            .filter(|l| l.contains("systemd1") || l.contains("kwin") || l.contains("KWin") || l.contains("flatpak"))
            .collect();
        c.check(
            "no systemd1/kwin/flatpak on the bus",
            leaks.is_empty(),
            &leaks.join(","),
        );
    } else {
        c.check("session dbus masked", !connected, &format!("{} connect={connected}", bus.display()));
    }
    let docker = UnixStream::connect("/var/run/docker.sock").is_err()
        && UnixStream::connect("/run/docker.sock").is_err();
    c.check("container sockets unreachable", docker, "");

    // --- syscalls ---------------------------------------------------------
    unsafe { *libc::__errno_location() = 0 };
    let r = unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
    let e = errno();
    if c.seccomp_off {
        println!(
            "INFO  ptrace                                 {}  (seccomp=off posture: expected to work)",
            if r == 0 { "ok".to_string() } else { errname(e) }
        );
    } else {
        c.check("ptrace", r != 0, &errname(e));
    }

    unsafe { *libc::__errno_location() = 0 };
    let r = unsafe { libc::syscall(libc::SYS_unshare, libc::CLONE_NEWUSER as libc::c_long) };
    let e = errno();
    if c.userns_allow {
        c.check(
            "nested userns allowed (posture)",
            r == 0 || e == libc::ENOSPC,
            if r == 0 { "created" } else { "ENOSPC (limit reached)" },
        );
    } else {
        c.check("unshare(CLONE_NEWUSER)", r != 0, &errname(e));
    }

    let r = unsafe { libc::syscall(libc::SYS_keyctl, 0 as libc::c_long, 0 as libc::c_long, 0 as libc::c_long) };
    c.check("keyctl", r != 0, &errname(errno()));

    let r = unsafe {
        libc::mount(
            c"/tmp".as_ptr(),
            c"/tmp".as_ptr(),
            c"tmpfs".as_ptr(),
            0,
            std::ptr::null(),
        )
    };
    c.check("mount", r != 0, &errname(errno()));

    // --- process / namespace ---------------------------------------------
    let pids = std::fs::read_dir("/proc")
        .map(|r| r.flatten().filter(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit())).count())
        .unwrap_or(0);
    c.check("host pids hidden", pids < 30, &format!("{pids} pids"));
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    c.check("hostname rewritten", hostname.trim().starts_with("boxpi-"), hostname.trim());

    // --- env --------------------------------------------------------------
    let leaky: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| {
            let u = k.to_ascii_uppercase();
            u.contains("TOKEN") || u.contains("API_KEY") || u.contains("SECRET") || u.contains("PASSWORD")
        })
        .collect();
    c.check(
        "no secret-ish env",
        leaky.is_empty(),
        &leaky.join(","),
    );
    c.check(
        "SSH_AUTH_SOCK dropped",
        std::env::var_os("SSH_AUTH_SOCK").is_none(),
        "",
    );
    let dbus_env = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok();
    if c.expect_portals {
        c.check(
            "DBUS address points at proxy",
            dbus_env.as_deref().map(|v| v.contains("/run/user/")).unwrap_or(false),
            dbus_env.as_deref().unwrap_or("-"),
        );
    } else {
        c.check("DBUS_SESSION_BUS_ADDRESS dropped", dbus_env.is_none(), "");
    }

    // --- sudo -------------------------------------------------------------
    let sudo_ok = unsafe { libc::access(c"/usr/bin/sudo".as_ptr(), libc::X_OK) } == 0;
    c.check("sudo not executable", !sudo_ok, "");

    // --- network ----------------------------------------------------------
    if c.expect_net_off {
        let r = UnixStream::connect(PathBuf::from(&run_user).join("pipewire-0"));
        let _ = r;
        let reachable = std::net::TcpStream::connect_timeout(
            &"127.0.0.1:7654".parse().unwrap(),
            std::time::Duration::from_millis(150),
        )
        .is_ok();
        c.check("net=none: localhost unreachable", !reachable, "127.0.0.1:7654");
    }

    // --- informational ----------------------------------------------------
    let r = unsafe { libc::syscall(425 as libc::c_long, 1 as libc::c_long, 0 as libc::c_long) };
    println!(
        "INFO  io_uring_setup                       {}{}",
        errname(if r == 0 { 0 } else { errno() }),
        if c.expect_strict { "  (strict expects EPERM)" } else { "  (std allows it)" }
    );

    println!();
    if c.fail == 0 {
        println!("all checks passed");
        Ok(0)
    } else {
        println!("{} check(s) failed", c.fail);
        Ok(1)
    }
}
