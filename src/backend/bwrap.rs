//! bubblewrap backend: policy -> argv. The mount order here is invariant I4
//! from docs/boundary.md; do not reorder without re-running the probe matrix.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::backend::{Backend, Compiled, Runtime};
use crate::envs;
use crate::policy::{Audio, Dbus, Device, Display, HomeMode, Input, Net, SeccompMode, Spec, UsernsMode};
use crate::seccomp;
use crate::state::{sanitize, state_root, KeyDirs};

/// Fixed fd number the seccomp program is parked on before exec.
const SECCOMP_FD: i32 = 95;

pub struct BwrapBackend;

impl Backend for BwrapBackend {
    fn name(&self) -> &'static str {
        "bwrap"
    }
    fn compile(&self, spec: &Spec, dirs: &KeyDirs, rt: &Runtime) -> Result<Compiled, String> {
        compile(spec, dirs, rt)
    }
}

struct A(Vec<OsString>);

impl A {
    fn new() -> Self {
        A(Vec::new())
    }
    fn arg<S: AsRef<OsStr>>(&mut self, s: S) -> &mut Self {
        self.0.push(s.as_ref().to_os_string());
        self
    }
    fn flag_path(&mut self, flag: &str, p: &Path) -> &mut Self {
        self.arg(flag);
        self.0.push(p.as_os_str().to_os_string());
        self
    }
    fn bind_ro(&mut self, src: &Path, dest: &Path) -> &mut Self {
        self.arg("--ro-bind");
        self.0.push(src.as_os_str().to_os_string());
        self.0.push(dest.as_os_str().to_os_string());
        self
    }
    fn bind_rw(&mut self, src: &Path, dest: &Path) -> &mut Self {
        self.arg("--bind");
        self.0.push(src.as_os_str().to_os_string());
        self.0.push(dest.as_os_str().to_os_string());
        self
    }
    fn dev_bind(&mut self, src: &Path, dest: &Path) -> &mut Self {
        self.arg("--dev-bind");
        self.0.push(src.as_os_str().to_os_string());
        self.0.push(dest.as_os_str().to_os_string());
        self
    }
}

const X11_WRAPPER: &str = r#"
Xwayland -terminate -noreset :9 >/tmp/.boxpi-xwayland.log 2>&1 &
XPID=$!
i=0
while [ ! -S /tmp/.X11-unix/X9 ] && [ "$i" -lt 200 ]; do i=$((i+1)); sleep 0.02; done
export DISPLAY=:9
"$@"
rc=$?
kill "$XPID" 2>/dev/null
exit $rc
"#;

/// Linux hostnames are capped at 64 bytes including NUL; a named environment
/// `profile:name` can exceed that with a valid 64-char env name, which makes
/// bwrap fail with `sethostname: Invalid argument`. Sanitise and truncate.
fn box_hostname(key: &str) -> String {
    let mut h = format!("boxpi-{}", sanitize(key));
    const MAX: usize = 63;
    if h.len() > MAX {
        h.truncate(MAX);
    }
    h
}

pub fn compile(spec: &Spec, dirs: &KeyDirs, rt: &Runtime) -> Result<Compiled, String> {
    let run_user = PathBuf::from(format!("/run/user/{}", spec.uid));
    let mut a = A::new();
    let mut inherit = Vec::new();

    // ---- namespaces -------------------------------------------------------
    a.arg("--unshare-all");
    if spec.net == Net::Host {
        a.arg("--share-net");
    }
    a.arg("--unshare-user");
    if spec.userns == UsernsMode::Deny && userns_disable_supported() {
        a.arg("--disable-userns");
        a.arg("--assert-userns-disabled");
    }
    a.arg("--die-with-parent");
    // bwrap's --new-session calls setsid(), disconnecting the payload from the
    // controlling terminal. That is fine (and useful) for non-interactive
    // launches, but breaks interactive shells/TUIs when boxpi's stdio is a
    // terminal: bash loses job control and fish aborts with `No TTY for
    // interactive shell (tcgetpgrp failed)` / `setpgid: ENOTTY`. Keep the
    // terminal session connected when any standard fd is a tty; TIOCSTI input
    // injection is blocked by the kernel on modern Linux (legacy_tiocsti=0).
    let interactive_tty = (0..=2).any(|fd| unsafe { libc::isatty(fd) != 0 });
    if !interactive_tty {
        a.arg("--new-session");
    }
    a.arg("--hostname");
    a.arg(box_hostname(&spec.key));
    a.arg("--clearenv");

    // ---- base filesystem --------------------------------------------------
    let root = Path::new("/");
    a.bind_ro(root, root);
    a.flag_path("--dev", Path::new("/dev"));
    a.flag_path("--proc", Path::new("/proc"));
    for t in ["/tmp", "/var/tmp"] {
        if spec.tmpfs_size > 0 {
            a.arg("--size").arg(spec.tmpfs_size.to_string());
        }
        a.flag_path("--tmpfs", Path::new(t));
    }
    a.flag_path("--tmpfs", &run_user);

    // ---- in-box boundary manifest ----------------------------------------
    // Host state root is masked inside the box, so write the manifest on the
    // host and bind it read-only into the box's private runtime dir.
    let manifest_host = dirs.root.join("boundary.txt");
    std::fs::write(&manifest_host, spec.boundary_manifest(spec.home.label(), &[]))
        .map_err(|e| format!("boundary manifest {}: {e}", manifest_host.display()))?;
    let manifest_box = run_user.join("boxpi-boundary.txt");
    a.bind_ro(&manifest_host, &manifest_box);

    // ---- home -------------------------------------------------------------
    match spec.home {
        HomeMode::Ro => {
            a.bind_ro(&spec.host_home, &spec.host_home);
        }
        HomeMode::OverlayEphemeral => {
            a.flag_path("--overlay-src", &spec.host_home);
            a.flag_path("--tmp-overlay", &spec.host_home);
        }
        HomeMode::OverlayPersist => {
            a.flag_path("--overlay-src", &spec.host_home);
            a.arg("--overlay");
            a.arg(&dirs.upper).arg(&dirs.work).arg(&spec.host_home);
        }
        HomeMode::DirPersist => {
            a.bind_rw(&dirs.apphome, &spec.host_home);
        }
    }
    // Host path grants: real binds (passthrough, shared caches, rw) and ro
    // views. Mounted broad-to-narrow before the masks so the more specific
    // grant wins (e.g. ro ~/.pi + rw ~/.pi/agent/sessions, or the reverse),
    // while secret/exec masks still override everything below.
    let mut host_grants: Vec<(usize, bool, &Path)> = Vec::new();
    for p in &spec.passthrough {
        host_grants.push((p.components().count(), true, p.as_path()));
    }
    for p in &spec.shared_caches {
        host_grants.push((p.components().count(), true, p.as_path()));
    }
    for p in &spec.ro {
        host_grants.push((p.components().count(), false, p.as_path()));
    }
    for p in &spec.rw {
        host_grants.push((p.components().count(), true, p.as_path()));
    }
    host_grants.sort_by_key(|(depth, _, p)| (*depth, *p));
    for (_, writable, p) in host_grants {
        if writable {
            a.bind_rw(p, p);
        } else if p.is_dir() {
            // ro view: reads from the host, writes vanish into a tmp-overlay.
            a.flag_path("--overlay-src", p);
            a.flag_path("--tmp-overlay", p);
        } else {
            a.bind_ro(p, p);
        }
    }
    // hide every app's overlay upper (they live under $HOME and would otherwise
    // be readable/tamperable from inside the box). Mask both the active state
    // root and the default ~/.local/state/boxpi so a custom XDG_STATE_HOME
    // cannot leave older keys readable.
    let mut state_paths = vec![state_root(), spec.host_home.join(".local/state/boxpi")];
    state_paths.sort();
    state_paths.dedup();
    state_paths.sort_by_key(|p| (p.components().count(), p.clone()));
    let mut masked_roots: Vec<PathBuf> = Vec::new();
    for p in state_paths {
        if masked_roots.iter().any(|r| p.starts_with(r)) {
            continue;
        }
        a.flag_path("--tmpfs", &p);
        masked_roots.push(p);
    }

    // ---- container sockets (never granted) --------------------------------
    for p in ["/run/podman", "/run/docker", "/run/containers"] {
        let p = Path::new(p);
        if p.exists() {
            a.flag_path("--tmpfs", p);
        }
    }
    for p in ["/run/docker.sock", "/run/podman/podman.sock", "/var/run/docker.sock"] {
        let p = Path::new(p);
        if p.is_file() {
            a.bind_ro(&dirs.stub, p);
        }
    }

    // ---- secret masks (content blanked) ------------------------------------
    for d in &spec.mask_read_dirs {
        a.flag_path("--tmpfs", d);
    }
    for f in &spec.mask_read_files {
        a.bind_ro(&dirs.stub, f);
    }

    // ---- exec surface (readable, writes neutralised) ----------------------
    for d in &spec.mask_exec_dirs {
        a.flag_path("--overlay-src", d);
        a.flag_path("--tmp-overlay", d);
    }
    for f in &spec.mask_exec_files {
        // A file that is also a secret-read mask (e.g. ~/.npmrc) was already
        // replaced with a blank read-only stub above. Binding the host file
        // here would re-expose its content; keep the secret mask in force.
        // If narrow removed it from mask_read_files, it is bound host-ro here
        // instead (readable for the app, writes still EROFS).
        if spec.mask_read_files.contains(f) {
            continue;
        }
        a.bind_ro(f, f);
    }
    for b in &spec.mask_exec_bins {
        a.bind_ro(&dirs.stub, b);
    }

    // A narrow target that lives inside a wholly-masked directory: bind the concrete
    // file back (rw) after the mask, so an app can read its own credential file
    // (which is also why those credentials should be rotated).
    for p in &spec.narrow_rebind {
        if spec.mask_exec_files.contains(p) {
            // Exec-surface targets stay read-only even when narrowed.
            a.bind_ro(p, p);
        } else {
            a.bind_rw(p, p);
        }
    }


    // ---- devices ----------------------------------------------------------
    let dri = Path::new("/dev/dri");
    if spec.devices.contains(&Device::Gpu) && dri.exists() {
        a.dev_bind(dri, dri);
    } else if spec.devices.contains(&Device::GpuRender) && dri.exists() {
        for p in glob_paths(dri, "renderD*") {
            a.dev_bind(&p, &p);
        }
    }
    if spec.devices.contains(&Device::Snd) && Path::new("/dev/snd").exists() {
        a.dev_bind(Path::new("/dev/snd"), Path::new("/dev/snd"));
    }
    if spec.devices.contains(&Device::Nvidia) {
        for p in glob_paths(Path::new("/dev"), "nvidia*") {
            a.dev_bind(&p, &p);
        }
        if Path::new("/proc/driver/nvidia").exists() {
            a.bind_ro(Path::new("/proc/driver/nvidia"), Path::new("/proc/driver/nvidia"));
        }
    }
    match spec.input {
        Input::Off => {}
        Input::All => {
            if Path::new("/dev/input").exists() {
                a.dev_bind(Path::new("/dev/input"), Path::new("/dev/input"));
            }
        }
        Input::Joystick => {
            for p in joystick_events() {
                a.dev_bind(&p, &p);
            }
            if Path::new("/run/udev").exists() {
                a.bind_ro(Path::new("/run/udev"), Path::new("/run/udev"));
            }
        }
    }

    // ---- display / audio sockets -----------------------------------------
    let mut wayland_name: Option<String> = None;
    if spec.display != Display::Off {
        if let Some((host, name)) = wayland_socket(&run_user) {
            let dest = run_user.join("wayland-0");
            a.bind_rw(&host, &dest);
            // inside the box the socket is always wayland-0, whatever the host called it
            wayland_name = Some("wayland-0".to_string());
            let _ = name;
        } else {
            return Err(format!(
                "display = {:?} but there is no wayland-* socket under {}",
                spec.display.label(),
                run_user.display()
            ));
        }
    }
    if spec.dbus == Dbus::Portals {
        let sock = rt
            .dbus_socket
            .as_ref()
            .ok_or("dbus=portals but the runtime has no proxy socket")?;
        let dest = run_user.join("bus");
        a.bind_rw(sock, &dest);
        // document portal: the only sanctioned way FileChooser hands a host file in
        let doc = run_user.join("doc");
        if doc.exists() {
            a.bind_rw(&doc, &doc);
        }
    }
    if spec.audio == Audio::Full {
        let pw = run_user.join("pipewire-0");
        if pw.exists() {
            a.bind_rw(&pw, &pw);
        }
        let pulse = run_user.join("pulse");
        if pulse.exists() {
            a.bind_rw(&pulse, &pulse);
        }
    }

    // ---- seccomp ----------------------------------------------------------
    if spec.seccomp != SeccompMode::Off {
        let strict = spec.seccomp == SeccompMode::Strict;
        let prog = seccomp::program(strict);
        let file = seccomp::temp_fd(&prog).map_err(|e| format!("seccomp filter: {e}"))?;
        seccomp::park_fd(&file, SECCOMP_FD).map_err(|e| format!("seccomp fd: {e}"))?;
        a.arg("--seccomp");
        a.arg(SECCOMP_FD.to_string());
        inherit.push(file);
    }

    // ---- environment ------------------------------------------------------
    let mut env = envs::select(spec, wayland_name.as_deref());
    for (k, v) in &spec.env_extra {
        env.retain(|(x, _)| x != k);
        env.push((k.clone(), v.clone()));
    }
    let mut env = env;
    for (k, v) in [
        ("BOXPI_INSIDE", "1".to_string()),
        ("BOXPI_PROFILE", spec.profile.clone()),
        ("BOXPI_KEY", spec.key.clone()),
        ("BOXPI_BOUNDARY", manifest_box.display().to_string()),
    ] {
        env.retain(|(x, _)| x != k);
        env.push((k.to_string(), v));
    }
    for (k, v) in env {
        a.arg("--setenv").arg(k).arg(v);
    }

    // ---- payload ----------------------------------------------------------
    a.flag_path("--chdir", &spec.cwd);
    a.arg("--");
    if spec.display == Display::WaylandX11 {
        a.arg("/bin/sh");
        a.arg("-c");
        a.arg(X11_WRAPPER);
        a.arg("boxpi-x11");
        for c in &spec.command {
            a.arg(c);
        }
    } else {
        for c in &spec.command {
            a.arg(c);
        }
    }

    Ok(Compiled {
        program: PathBuf::from("bwrap"),
        args: a.0,
        inherit,
        notes: Vec::new(),
        home_label: None,
        clear_env: false,
        cleanup: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_fits_linux_limit_and_is_sanitised() {
        let long = format!("agent:{}", "a".repeat(64));
        let h = box_hostname(&long);
        assert!(h.len() <= 63, "hostname too long: {} bytes", h.len());
        assert!(h.starts_with("boxpi-"));
        assert!(!h.contains(':') && !h.contains('/'));
        assert_eq!(box_hostname("agent:dev"), "boxpi-agent_dev");
    }
}

fn glob_paths(dir: &Path, pat: &str) -> Vec<PathBuf> {
    let mut v = Vec::new();
    let (prefix, suffix) = match pat.split_once('*') {
        Some((p, s)) => (p, s),
        None => (pat, ""),
    };
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with(prefix) && n.ends_with(suffix) {
                v.push(e.path());
            }
        }
    }
    v.sort();
    v
}

/// Wayland sockets are per-session, so they are discovered at launch time.
/// Desktop sessions call it `wayland-N`; SteamOS Game Mode (gamescope) calls it
/// `gamescope-N` — same thing, different name, and `gamescope-N-ei` is the EIS
/// socket for Xwayland input, not a wl_display.
pub fn wayland_socket(run_user: &Path) -> Option<(PathBuf, String)> {
    let rd = std::fs::read_dir(run_user).ok()?;
    let mut candidates: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let Some(n) = p.file_name().and_then(|n| n.to_str()) else {
                return false;
            };
            if n.ends_with(".lock") {
                return false;
            }
            let wayland = n.starts_with("wayland-");
            let gamescope = n.starts_with("gamescope-")
                && n.chars().last().map(|c| c.is_ascii_digit()).unwrap_or(false);
            wayland || gamescope
        })
        .collect();
    // prefer a real `wayland-N`; fall back to gamescope
    candidates.sort_by_key(|p| {
        let n = p.file_name().unwrap_or_default().to_string_lossy().to_string();
        (if n.starts_with("wayland-") { 0 } else { 1 }, n)
    });
    let p = candidates.into_iter().next()?;
    let name = p.file_name()?.to_str()?.to_string();
    Some((p, name))
}

/// Joysticks are selected from the udev db, not from `/dev/input/by-id` names
/// (gamepads show up there as `-event-mouse` / `-event-kbd`).
pub fn joystick_events() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/run/udev/data") {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            let Some(minor) = n.strip_prefix("c13:") else {
                continue;
            };
            let Ok(txt) = std::fs::read_to_string(e.path()) else {
                continue;
            };
            if txt.lines().any(|l| l.trim() == "E:ID_INPUT_JOYSTICK=1") {
                let node = PathBuf::from(format!("/dev/input/event{minor}"));
                // udev db can outlive the node (unplugged controller): only bind real nodes
                if node.exists() {
                    v.push(node);
                }
            }
        }
    }
    v.sort();
    for js in glob_paths(Path::new("/dev/input"), "js*") {
        v.push(js);
    }
    v
}

/// `--disable-userns` needs kernel >= 6.10. On older kernels we omit it instead
/// of silently pretending nested user namespaces are blocked.
pub fn userns_disable_supported() -> bool {
    let rel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut nums = rel
        .trim()
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty());
    let major: u32 = nums.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor: u32 = nums.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (major, minor) >= (6, 10)
}

pub fn bwrap_version() -> Option<String> {
    let out = std::process::Command::new("bwrap").arg("--version").output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Real mount probe: try exactly the overlay we are about to use.
pub fn overlay_works(home: &Path, upper: &Path, work: &Path) -> bool {
    std::process::Command::new("bwrap")
        .arg("--ro-bind")
        .arg("/")
        .arg("/")
        .arg("--overlay-src")
        .arg(home)
        .arg("--overlay")
        .arg(upper)
        .arg(work)
        .arg(home)
        .arg("--die-with-parent")
        .arg("/bin/true")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
