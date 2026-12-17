//! Environment allowlist. The single most effective secret-leak control in
//! practice: inherited env vars (`*_TOKEN`, `*_API_KEY`, `SSH_AUTH_SOCK`,
//! `DBUS_SESSION_BUS_ADDRESS`) beat `~/.ssh` as an exfiltration route.

use crate::policy::{Audio, Display, Dbus, Spec};

const ALLOW: &[&str] = &[
    "PATH",
    "TERM",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "LC_NUMERIC",
    "LC_TIME",
    "LC_COLLATE",
    "LC_MONETARY",
    "TZ",
    "SHELL",
    "USER",
    "LOGNAME",
    // Terminal capability metadata (no secrets): without TERMINFO/COLORTERM a
    // non-system TERM such as xterm-ghostty has no terminfo inside the box, so
    // line editors and TUIs lose backspace/colours.
    "TERMINFO",
    "TERMINFO_DIRS",
    "COLORTERM",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
    "COLORFGBG",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_TYPE",
    "XDG_SESSION_DESKTOP",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_DATA_DIRS",
];

pub fn select(spec: &Spec, wayland: Option<&str>) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for k in ALLOW {
        if let Some(v) = std::env::var_os(k) {
            out.push((k.to_string(), v.to_string_lossy().to_string()));
        }
    }

    let set = |out: &mut Vec<(String, String)>, k: &str, v: String| {
        out.retain(|(x, _)| x != k);
        out.push((k.to_string(), v));
    };

    set(&mut out, "HOME", spec.host_home.display().to_string());
    if !out.iter().any(|(k, _)| k == "PATH") {
        set(&mut out, "PATH", "/usr/local/bin:/usr/bin:/bin".into());
    }
    if !out.iter().any(|(k, _)| k == "TERM") {
        set(&mut out, "TERM", "xterm-256color".into());
    }
    if !out.iter().any(|(k, _)| k == "LANG") {
        set(&mut out, "LANG", "C.UTF-8".into());
    }
    set(&mut out, "TMPDIR", "/tmp".into());
    set(&mut out, "XDG_RUNTIME_DIR", format!("/run/user/{}", spec.uid));

    if spec.display != Display::Off {
        if let Some(w) = wayland {
            set(&mut out, "WAYLAND_DISPLAY", w.to_string());
        }
        set(&mut out, "XDG_SESSION_TYPE", "wayland".into());
    }
    if spec.audio == Audio::Full {
        set(
            &mut out,
            "PULSE_SERVER",
            format!("unix:/run/user/{}/pulse/native", spec.uid),
        );
        set(&mut out, "PIPEWIRE_REMOTE", "pipewire-0".into());
    }
    if spec.dbus == Dbus::Portals {
        set(
            &mut out,
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path=/run/user/{}/bus", spec.uid),
        );
    }
    out
}
