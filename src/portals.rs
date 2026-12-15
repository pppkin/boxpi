#![allow(dead_code)] // Linux-only at call sites; kept type-checked on macOS
//! `dbus = "portals"`: a filtered session-bus proxy instead of the whole bus.
//!
//! The proxy is name-based, so "talk to org.freedesktop.portal.Desktop" alone
//! would also hand over ScreenCast / RemoteDesktop / InputCapture. The rule set
//! below is therefore interface-level: only the calls listed here get through.
//! Anything not listed is invisible to the sandbox.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use crate::policy::Spec;

/// Interface-level allowlist on `org.freedesktop.portal.Desktop`.
/// Deliberately absent: ScreenCast, RemoteDesktop, InputCapture, Camera,
/// Location, GlobalShortcuts, FileTransfer.
const PORTAL_CALLS: &[&str] = &[
    "org.freedesktop.portal.FileChooser",   // open/save dialogs (user picks the file)
    "org.freedesktop.portal.OpenURI",       // "open this link"
    "org.freedesktop.portal.Settings",      // dark mode / colour scheme
    "org.freedesktop.portal.Notification",  // notifications
    "org.freedesktop.portal.Inhibit",       // "don't suspend while playing"
    "org.freedesktop.portal.ProxyResolver", // required by libproxy in portals
    "org.freedesktop.portal.Request",       // Close() on our own request handles
    "org.freedesktop.DBus.Properties",      // Settings property reads
    "org.freedesktop.DBus.Peer",
    "org.freedesktop.DBus.Introspectable",
];

pub struct Portals {
    pub child: Child,
    pub dir: PathBuf,
    pub socket: PathBuf,
}

impl Drop for Portals {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn runtime_dir() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() })))
}

pub fn start(_spec: &Spec) -> Result<Portals, String> {
    let bus = std::env::var("DBUS_SESSION_BUS_ADDRESS")
        .map_err(|_| "dbus=portals needs DBUS_SESSION_BUS_ADDRESS (not in a graphical session?)".to_string())?;
    if crate::doctor::which("xdg-dbus-proxy").is_none() {
        return Err("dbus=portals needs xdg-dbus-proxy (pacman -S xdg-dbus-proxy)".into());
    }

    let dir = runtime_dir().join(format!("boxpi-dbus-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new()
        .mode_700()
        .recursive(true)
        .create(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let socket = dir.join("bus");

    let mut cmd = Command::new("xdg-dbus-proxy");
    cmd.arg(&bus).arg(&socket).arg("--filter");
    for c in PORTAL_CALLS {
        cmd.arg(format!("--call=org.freedesktop.portal.Desktop={c}@/org/freedesktop/portal/desktop"));
        cmd.arg(format!(
            "--call=org.freedesktop.portal.Desktop={c}@/org/freedesktop/portal/desktop/*"
        ));
    }
    // reply signals for our own request handles
    cmd.arg("--talk=org.freedesktop.portal.Desktop");
    cmd.arg("--talk=org.freedesktop.DBus");
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| format!("xdg-dbus-proxy: {e}"))?;

    // wait for the proxy to listen (or fail fast)
    for _ in 0..200 {
        if socket.exists() {
            return Ok(Portals { child, dir, socket });
        }
        if let Ok(Some(st)) = child.try_wait() {
            let mut msg = String::new();
            if let Some(err) = child.stderr.take() {
                use std::io::Read;
                let mut s = String::new();
                let _ = std::io::BufReader::new(err).read_to_string(&mut s);
                msg = s.trim().to_string();
            }
            let _ = std::fs::remove_dir_all(&dir);
            return Err(format!(
                "xdg-dbus-proxy exited immediately ({:?}): {msg}",
                st.code()
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = std::fs::remove_dir_all(&dir);
    Err("xdg-dbus-proxy did not become ready within 2s".into())
}

trait Mode700 {
    fn mode_700(&mut self) -> &mut Self;
}

impl Mode700 for std::fs::DirBuilder {
    fn mode_700(&mut self) -> &mut Self {
        use std::os::unix::fs::DirBuilderExt;
        self.mode(0o700)
    }
}
