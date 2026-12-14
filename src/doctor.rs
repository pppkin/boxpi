//! Dependency + capability probe. Everything the launcher *assumes* is checked
//! here so a broken assumption shows up as a red line instead of a silent
//! downgrade at run time.

use std::path::{Path, PathBuf};

use crate::backend::bwrap;
use crate::policy;
use crate::state;

pub fn which(cmd: &str) -> Option<String> {
    let p = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&p) {
        let c = dir.join(cmd);
        if c.is_file() {
            return Some(c.display().to_string());
        }
    }
    None
}

fn fs_name(p: &Path) -> String {
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) else {
        return "?".into()
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return "?".into();
    }
    let t = st.f_type as i64;
    match t {
        0x9123_683E => "btrfs",
        0xEF53 => "ext4",
        0x5846_5342 => "xfs",
        0x0102_1994 => "tmpfs",
        0x794C_7630 => "overlay",
        0x2FC1_2FC1 => "zfs",
        0x6573_5546 => "f2fs",
        0x5346_5542 => "fuseblk",
        0x0000_6969 => "nfs",
        _ => return format!("fs(0x{t:x})"),
    }
    .to_string()
}

fn ok(b: bool) -> &'static str {
    if b {
        "ok"
    } else {
        "MISSING"
    }
}

pub fn run() -> Result<i32, String> {
    let mut bad = 0usize;
    let line = |status: &str, name: &str, detail: &str| {
        println!("{status:<8} {name:<34} {detail}");
    };

    let rel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_string();
    line("INFO", "kernel", &rel);

    let maxu = std::fs::read_to_string("/proc/sys/user/max_user_namespaces")
        .unwrap_or_default()
        .trim()
        .to_string();
    let userns = maxu.parse::<u64>().unwrap_or(0) > 0;
    line(ok(userns), "unprivileged userns", &format!("max_user_namespaces={maxu}"));
    if !userns {
        bad += 1;
    }

    let bv = bwrap::bwrap_version();
    line(ok(bv.is_some()), "bwrap", bv.as_deref().unwrap_or("-"));
    if bv.is_none() {
        bad += 1;
    }

    let can_disable = bwrap::userns_disable_supported();
    line(
        ok(can_disable),
        "kernel >= 6.10 (--disable-userns)",
        if can_disable { "nested userns can be disabled" } else { "too old: hardening step skipped" },
    );

    // real sandbox smoke test
    let smoke = std::process::Command::new("bwrap")
        .args(["--unshare-all", "--unshare-user", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--die-with-parent", "--", "/bin/true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    line(ok(smoke), "bwrap can actually start a sandbox", "");
    if !smoke {
        bad += 1;
    }

    let home = policy::home_dir();
    let fsn = fs_name(&home);
    let dirs = state::ensure_key_dirs("doctor").map_err(|e| e.to_string())?;
    let ov = bwrap::overlay_works(&home, &dirs.upper, &dirs.work);
    line(
        ok(ov),
        "overlay on $HOME",
        &format!(
            "{fsn} · {}",
            if ov { "usable" } else { "unusable -> will fall back to dir-persist" }
        ),
    );
    if !ov {
        bad += 1;
    }
    let _ = std::fs::remove_dir_all(&dirs.root);

    let run_user = PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() }));
    let wl = bwrap::wayland_socket(&run_user);
    line(ok(wl.is_some()), "wayland socket", &wl.map(|(_, n)| n).unwrap_or_default());
    let xw = which("Xwayland");
    line(ok(xw.is_some()), "Xwayland (display=wayland+x11)", &xw.unwrap_or_default());
    let dbp = which("xdg-dbus-proxy");
    line(
        ok(dbp.is_some()),
        "xdg-dbus-proxy (dbus=portals)",
        &dbp.clone()
            .unwrap_or_else(|| "not installed: pacman -S xdg-dbus-proxy".into()),
    );

    let dri = Path::new("/dev/dri");
    line(
        ok(dri.exists()),
        "GPU /dev/dri",
        &if dri.exists() { "present" } else { "absent" },
    );
    match crate::probe::run_gpu_smoke() {
        None => line(
            "SKIP",
            "gpu offscreen smoke",
            "helper not built (cargo build should produce it)",
        ),
        Some((code, txt)) => line(
            if code == 0 { "ok" } else { "warn" },
            "gpu offscreen smoke",
            &txt.lines().collect::<Vec<_>>().join(" | "),
        ),
    }
    let js = bwrap::joystick_events();
    line(
        "INFO",
        "joysticks (udev ID_INPUT_JOYSTICK)",
        &if js.is_empty() {
            "none".to_string()
        } else {
            js.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(" ")
        },
    );
    line(ok(Path::new("/run/udev").exists()), "/run/udev (Steam Input/SDL)", "");
    let iou = std::fs::read_to_string("/proc/sys/kernel/io_uring_disabled")
        .unwrap_or_default()
        .trim()
        .to_string();
    line("INFO", "kernel.io_uring_disabled", &iou);
    let yama = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .unwrap_or_default()
        .trim()
        .to_string();
    line("INFO", "yama/ptrace_scope", &yama);

    let sdr = which("systemd-run");
    line(
        ok(sdr.is_some()),
        "systemd-run (--user resource limits)",
        &sdr.unwrap_or_else(|| "missing -> --mem/--tasks unavailable".into()),
    );
    let cgv2 = std::fs::read_to_string("/sys/fs/cgroup/cgroup.controllers").is_ok();
    line(
        ok(cgv2),
        "cgroup v2 + user delegation",
        "/sys/fs/cgroup/cgroup.controllers",
    );
    let st_writable = std::fs::create_dir_all(state::state_root()).is_ok();
    line(
        ok(st_writable),
        "state dir",
        &state::state_root().display().to_string(),
    );
    if !st_writable {
        bad += 1;
    }

    println!();
    if bad == 0 {
        println!("doctor: everything ready");
        Ok(0)
    } else {
        println!("doctor: {bad} item(s) need attention");
        Ok(1)
    }
}
