//! Boundary self-test. The interesting property of boxpi is not that it builds
//! an argv, but that every claim in docs/boundary.md can be re-checked by
//! running this and reading a red/green table.
//!
//! `probe::run` is the host half (builds a spec whose payload is ourselves with
//! the hidden `_probe_batch` subcommand); `probe::batch` is the in-sandbox half.

use std::ffi::OsString;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use crate::backend;
#[cfg(target_os = "linux")]
use crate::policy::HomeMode;
use crate::policy::{self, Net, Overrides};
use crate::state;

#[cfg(target_os = "linux")]
const RO_PROBE_BODY: &str = "boxpi-ro-probe-original\n";
#[cfg(target_os = "linux")]
const CACHE_PROBE_BODY: &str = "boxpi-cache-probe\n";

pub fn run(args: &[OsString]) -> Result<i32, String> {
    if std::env::var_os("BOXPI_INSIDE").is_some() {
        let manifest = std::env::var("BOXPI_BOUNDARY")
            .unwrap_or_else(|_| "$BOXPI_BOUNDARY (not set)".to_string());
        return Err(format!(
            "boxpi probe must run on the host: BOXPI_INSIDE is set and a box cannot re-apply its own \
             profile from inside. The effective policy of this box is readable at {manifest}; on the \
             host run `boxpi probe <env|profile>` for the red/green boundary table."
        ));
    }
    let mut target = "agent".to_string();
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
            _ => target = s,
        }
        i += 1;
    }
    // `boxpi probe <env>` when envs/<target>.toml exists, else a profile.
    let env = if policy::env_name_ok(&target) {
        policy::load_env(&target)?
    } else {
        None
    };
    let (profile_name, patch, env_name) = if let Some(env) = env {
        let profile_name = env.profile.clone();
        (profile_name, Some(env.grants()), Some(target.clone()))
    } else {
        (target.clone(), None, None)
    };
    let profile = policy::load_profile(&profile_name)?;
    let key = key.unwrap_or_else(|| match &env_name {
        Some(e) => format!("{profile_name}:{e}:probe"),
        None => format!("{profile_name}:probe"),
    });
    // Stable stem for the GPU/GUI helper keys (legacy: `agent:gpu` / `agent:gui`).
    let key_stem = match &env_name {
        Some(e) => format!("{profile_name}:{e}"),
        None => profile_name.clone(),
    };
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut command: Vec<OsString> = vec![exe.into_os_string(), "_probe_batch".into()];
    if profile.net == Net::Off {
        command.push("--net-off".into());
    }
    #[cfg(target_os = "macos")]
    let host_listener = {
        // A real local listener gives net=none / net=host a concrete thing to
        // reach (or fail to reach) on macOS.
        let l = std::net::TcpListener::bind("127.0.0.1:0").ok();
        command.push("--host-home".into());
        command.push(policy::home_dir().display().to_string().into());
        command.push("--state-root".into());
        command.push(state::state_root().display().to_string().into());
        if let Some(port) = l
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.port())
        {
            command.push("--host-port".into());
            command.push(port.to_string().into());
        }
        l
    };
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
    #[cfg(target_os = "linux")]
    let base_command = command.clone();
    let ov = Overrides { no_cwd_rw: env_name.is_some(), ..Default::default() };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let mut spec = policy::resolve(
        &profile_name,
        &profile,
        patch.as_ref(),
        &key,
        command,
        cwd.clone(),
        &ov,
    )?;
    #[cfg(target_os = "macos")]
    {
        // Tell the in-box checker what rlimits the host is about to apply so
        // the probe can prove they actually arrived across exec.
        let nproc = if spec.tasks_max > 0 {
            policy::macos_nproc_limit(&spec)
        } else {
            0
        };
        for (flag, val) in [
            ("--expect-fsize", spec.fsize),
            ("--expect-nofile", spec.nofile),
            ("--expect-cpu", spec.cpu_time),
            ("--expect-nproc", nproc),
        ] {
            spec.command.push(flag.into());
            spec.command.push(val.to_string().into());
        }
    }

    if std::env::var_os("BOXPI_SCOPED").is_none() {
        if let Some(err) = crate::enter_scope(&spec, false) {
            return Err(err);
        }
    }
    // Linux probe setup runs after the possible scope re-exec so host scratch
    // files are created exactly once (in the scoped process).
    #[cfg(target_os = "linux")]
    let linux_ctx = {
        let mut ov = Overrides { no_cwd_rw: env_name.is_some(), ..Default::default() };
        let ctx = LinuxProbeCtx::setup(&spec, &mut ov);
        spec = policy::resolve(
            &profile_name,
            &profile,
            patch.as_ref(),
            &key,
            base_command,
            cwd.clone(),
            &ov,
        )?;
        // Tell the in-box checker what rlimits the host is about to apply so
        // the probe can prove they actually arrived across exec (same flags as
        // macOS, minus the per-UID NPROC clamp).
        for (flag, val) in [
            ("--expect-fsize", spec.fsize),
            ("--expect-nofile", spec.nofile),
            ("--expect-cpu", spec.cpu_time),
        ] {
            spec.command.push(flag.into());
            spec.command.push(val.to_string().into());
        }
        ctx.append_flags(&mut spec.command);
        ctx
    };
    check_limits(&spec);

    let dirs = state::ensure_key_dirs(&spec.key).map_err(|e| e.to_string())?;
    let _lock = state::lock(&spec.key)?;
    #[cfg(target_os = "linux")]
    if spec.home == HomeMode::OverlayPersist
        && !backend::bwrap::overlay_works(&spec.host_home, &dirs.upper, &dirs.work)
    {
        spec.home = HomeMode::DirPersist;
        println!("note: overlay unavailable, degraded to dir-persist");
    }
    let (compiled, _guard) = crate::compile_with_runtime(&spec, &dirs)?;
    let home_label = compiled
        .home_label
        .as_deref()
        .unwrap_or_else(|| spec.home.label());
    let env_prefix = env_name
        .as_deref()
        .map(|e| format!("env={e} "))
        .unwrap_or_default();
    println!(
        "boxpi probe: {env_prefix}profile={} key={} home={} cache={}",
        spec.profile,
        spec.key,
        home_label,
        spec.cache.label()
    );
    for n in &compiled.notes {
        println!("note: {n}");
    }
    #[cfg(target_os = "macos")]
    let _fg = crate::SavedForeground::save();
    let mut cmd = std::process::Command::new(&compiled.program);
    if compiled.clear_env {
        cmd.env_clear();
    }
    cmd.args(&compiled.args);
    crate::apply_rlimits(&mut cmd, &spec);
    let status = match cmd.status() {
        Ok(s) => s,
        Err(e) => {
            compiled.cleanup();
            return Err(format!("starting {}: {e}", compiled.program.display()));
        }
    };
    compiled.cleanup();
    #[cfg(target_os = "macos")]
    let _keep_listener = &host_listener;
    let mut failures = i32::from(status.code().unwrap_or(1) != 0);
    #[cfg(target_os = "linux")]
    {
        linux_ctx.finish(&mut failures);
        linux_narrow_checks(&profile, &profile_name, &cwd, &mut failures);
    }

    // Second pass: run the GPU helper as the sandbox's *direct payload*.
    // It is deliberately not forked from the in-box batch: under some postures
    // (browser: seccomp=off + nested userns) forking inside the box makes bwrap
    // exit 255, and that path adds nothing to the self-test anyway.
    match gpu_smoke_once(&profile_name, &profile, patch.as_ref(), &key_stem, &dirs) {
        Ok(()) => {}
        Err(e) => {
            println!("FAIL  gpu offscreen smoke                 {e}");
            failures += 1;
        }
    }
    #[cfg(target_os = "macos")]
    match macos_gui_once(&profile_name, &profile, patch.as_ref(), &key_stem) {
        Ok(()) => {}
        Err(e) => {
            println!("FAIL  macOS GUI/screenshot smoke          {e}");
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
    patch: Option<&policy::AppOverride>,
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
    let ov = Overrides { no_cwd_rw: patch.is_some(), ..Default::default() };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let cmd: Vec<OsString> = vec![helper.into_os_string()];
    // Already inside the scope (probe::run did the re-exec), so neither re-enter it
    // nor print the limits a second time.
    let spec = policy::resolve(profile_name, profile, patch, &key, cmd, cwd, &ov)?;
    let dirs = state::ensure_key_dirs(&spec.key).map_err(|e| e.to_string())?;
    let _lock = state::lock(&spec.key)?;
    let (compiled, _guard) = crate::compile_with_runtime(&spec, &dirs)?;
    #[cfg(target_os = "macos")]
    let _fg = crate::SavedForeground::save();
    let mut cmd = std::process::Command::new(&compiled.program);
    if compiled.clear_env {
        cmd.env_clear();
    }
    cmd.args(&compiled.args);
    crate::apply_rlimits(&mut cmd, &spec);
    let out = cmd
        .output()
        .map_err(|e| format!("starting {}: {e}", compiled.program.display()))?;
    compiled.cleanup();
    let txt = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let txt = txt.trim();
    let code = out.status.code().unwrap_or(-1);
    let summary = txt
        .lines()
        .filter(|l| !l.contains("sandbox_extension_issue_file failed"))
        .collect::<Vec<_>>()
        .join(" | ");
    #[cfg(target_os = "macos")]
    let hardware = code == 0
        && txt.contains("gpu-compute: ok")
        && txt.contains("gpu-offscreen: ok");
    #[cfg(not(target_os = "macos"))]
    let hardware = !(txt.contains("llvmpipe") || txt.contains("softpipe") || txt.contains("vk: none"));
    let gpu_granted = profile.devices.iter().any(|d| {
        matches!(
            d,
            policy::Device::Gpu | policy::Device::GpuRender | policy::Device::Nvidia
        )
    });
    if code != 0 && code != 2 {
        return Err(summary);
    }
    if gpu_granted && !hardware {
        return Err(format!(
            "GPU was granted but compute/offscreen render failed: {summary}"
        ));
    }
    println!("PASS  gpu offscreen smoke                 {summary}");
    Ok(())
}

/// Host-side checks for the Linux probe: the real `ro` view must leave the host
/// untouched while writes stay local, and package-cache writes must be
/// host-visible for `cache = "shared"` or host-hidden for `cache = "private"`.
#[cfg(target_os = "linux")]
struct LinuxProbeCtx {
    ro_dir: Option<PathBuf>,
    cache_mode: Option<policy::CacheMode>,
    cache_paths: Vec<PathBuf>,
    cache_marker: String,
}

#[cfg(target_os = "linux")]
impl LinuxProbeCtx {
    fn setup(spec: &policy::Spec, ov: &mut Overrides) -> Self {
        let marker = format!(
            ".boxpi-probe-{}-{}",
            std::process::id(),
            state::sanitize(&spec.key)
        );
        let mut ctx = LinuxProbeCtx {
            ro_dir: None,
            cache_mode: None,
            cache_paths: Vec::new(),
            cache_marker: marker,
        };
        let ro = policy::home_dir()
            .join(".cache")
            .join(format!("boxpi-probe-ro-{}", std::process::id()));
        let ok = (|| -> std::io::Result<()> {
            let _ = std::fs::remove_dir_all(&ro);
            std::fs::create_dir_all(&ro)?;
            std::fs::write(ro.join("keep.txt"), RO_PROBE_BODY)
        })()
        .is_ok();
        if ok {
            if let Some(s) = ro.to_str() {
                ov.ro.push(s.to_string());
            }
            ctx.ro_dir = Some(ro);
        }
        let mut paths: Vec<PathBuf> = if spec.cache == policy::CacheMode::Shared {
            spec.shared_caches.clone()
        } else {
            policy::SHARED_CACHE_DIRS
                .iter()
                .flat_map(|p| policy::expand(p))
                .filter(|p| p.is_dir())
                .collect()
        };
        paths.sort();
        paths.dedup();
        for p in &paths {
            let _ = std::fs::remove_file(p.join(&ctx.cache_marker));
        }
        if !paths.is_empty() {
            ctx.cache_mode = Some(spec.cache);
            ctx.cache_paths = paths;
        }
        ctx
    }

    fn append_flags(&self, command: &mut Vec<OsString>) {
        if let Some(ro) = &self.ro_dir {
            command.push("--ro-probe".into());
            command.push(ro.clone().into_os_string());
        }
        if let Some(mode) = self.cache_mode {
            command.push("--cache-probe-mode".into());
            command.push(mode.label().into());
            command.push("--cache-probe-marker".into());
            command.push(self.cache_marker.clone().into());
            for p in &self.cache_paths {
                command.push("--cache-probe-path".into());
                command.push(p.clone().into_os_string());
            }
        }
    }

    fn finish(self, failures: &mut i32) {
        if let Some(ro) = &self.ro_dir {
            let keep = std::fs::read(ro.join("keep.txt"));
            let new_exists = ro.join("new.txt").exists();
            let unchanged = matches!(&keep, Ok(b) if b == RO_PROBE_BODY.as_bytes());
            let ok = unchanged && !new_exists;
            host_check(
                failures,
                "ro view host untouched",
                ok,
                if ok {
                    "host keep.txt unchanged, new.txt did not appear"
                } else {
                    "host file changed or new file appeared (LEAK)"
                },
            );
        }
        if let Some(mode) = self.cache_mode {
            match mode {
                policy::CacheMode::Shared => {
                    let leaked = self
                        .cache_paths
                        .iter()
                        .filter(|p| {
                            std::fs::read(p.join(&self.cache_marker))
                                .map(|b| b != CACHE_PROBE_BODY.as_bytes())
                                .unwrap_or(true)
                        })
                        .count();
                    let ok = leaked == 0;
                    let detail = if ok {
                        format!(
                            "{} cache dir(s) wrote through to the host",
                            self.cache_paths.len()
                        )
                    } else {
                        format!(
                            "{leaked}/{} marker(s) missing on host",
                            self.cache_paths.len()
                        )
                    };
                    host_check(failures, "cache=shared host-visible", ok, &detail);
                }
                policy::CacheMode::Private => {
                    let leaked = self
                        .cache_paths
                        .iter()
                        .filter(|p| p.join(&self.cache_marker).exists())
                        .count();
                    let ok = leaked == 0;
                    let detail = if ok {
                        format!(
                            "{} cache dir(s) stayed inside the box",
                            self.cache_paths.len()
                        )
                    } else {
                        format!(
                            "{leaked}/{} marker(s) reached the host (LEAK)",
                            self.cache_paths.len()
                        )
                    };
                    host_check(failures, "cache=private host-hidden", ok, &detail);
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxProbeCtx {
    fn drop(&mut self) {
        if let Some(ro) = &self.ro_dir {
            let _ = std::fs::remove_dir_all(ro);
        }
        for p in &self.cache_paths {
            let _ = std::fs::remove_file(p.join(&self.cache_marker));
        }
    }
}

#[cfg(target_os = "linux")]
fn host_check(failures: &mut i32, name: &str, ok: bool, detail: &str) {
    println!(
        "{}  {:<38} {}",
        if ok { "PASS" } else { "FAIL" },
        name,
        detail
    );
    if !ok {
        *failures += 1;
    }
}

/// Host-side proof that the hardened `narrow` rules still fail closed. Uses
/// scratch files under boxpi's own state dir; no sandbox run needed.
#[cfg(target_os = "linux")]
fn linux_narrow_checks(
    profile: &policy::Profile,
    profile_name: &str,
    cwd: &Path,
    failures: &mut i32,
) {
    let root = state::state_root().join(format!("probe-narrow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    if std::fs::create_dir_all(&root).is_err() {
        return;
    }
    let key = format!("{profile_name}:probe-narrow");
    let resolve = |app: &policy::AppOverride| -> Result<policy::Spec, String> {
        let cmd: Vec<OsString> = vec!["/bin/true".into()];
        policy::resolve(
            profile_name,
            profile,
            Some(app),
            &key,
            cmd,
            cwd.to_path_buf(),
            &Overrides::default(),
        )
    };

    let valid = root.join("valid.json");
    let _ = std::fs::write(&valid, "x");
    let valid_app = policy::AppOverride {
        mask_read: vec![valid.display().to_string()],
        narrow: vec![valid.display().to_string()],
        reason: "probe".into(),
        ..Default::default()
    };
    let ok = match resolve(&valid_app) {
        Ok(spec) => spec.narrow.contains(&valid) && !spec.mask_read_files.contains(&valid),
        Err(_) => false,
    };
    host_check(
        failures,
        "narrow policy: accepts masked file",
        ok,
        "file masked by app, unmasked with reason",
    );

    let dir = root.join("secretdir");
    let _ = std::fs::create_dir_all(&dir);
    let dir_app = policy::AppOverride {
        mask_read: vec![dir.display().to_string()],
        narrow: vec![dir.display().to_string()],
        reason: "probe".into(),
        ..Default::default()
    };
    let dir_rejected = resolve(&dir_app).is_err();
    let missing_app = policy::AppOverride {
        narrow: vec![root.join("missing.json").display().to_string()],
        reason: "probe".into(),
        ..Default::default()
    };
    let missing_rejected = resolve(&missing_app).is_err();
    let loose = root.join("loose.txt");
    let _ = std::fs::write(&loose, "x");
    let loose_app = policy::AppOverride {
        narrow: vec![loose.display().to_string()],
        reason: "probe".into(),
        ..Default::default()
    };
    let loose_rejected = resolve(&loose_app).is_err();
    let no_reason_app = policy::AppOverride {
        mask_read: vec![valid.display().to_string()],
        narrow: vec![valid.display().to_string()],
        reason: String::new(),
        ..Default::default()
    };
    let no_reason_rejected = resolve(&no_reason_app).is_err();
    let mut accepted = Vec::new();
    if !dir_rejected {
        accepted.push("directory");
    }
    if !missing_rejected {
        accepted.push("missing");
    }
    if !loose_rejected {
        accepted.push("unmasked");
    }
    if !no_reason_rejected {
        accepted.push("no-reason");
    }
    let ok = accepted.is_empty();
    let detail = if ok {
        "directory/missing/unmasked/no-reason all fail closed".to_string()
    } else {
        format!("accepted: {}", accepted.join(","))
    };
    host_check(failures, "narrow policy: rejects bad targets", ok, &detail);

    let ssh = root.join(".ssh");
    let _ = std::fs::create_dir_all(&ssh);
    let ssh_cfg = ssh.join("config");
    let _ = std::fs::write(&ssh_cfg, "x");
    let ssh_app = policy::AppOverride {
        mask_read: vec![ssh.display().to_string(), ssh_cfg.display().to_string()],
        narrow: vec![ssh_cfg.display().to_string()],
        reason: "probe".into(),
        ..Default::default()
    };
    let hard_rejected = resolve(&ssh_app).is_err();
    host_check(
        failures,
        "narrow policy: rejects hard secrets",
        hard_rejected,
        "~/.ssh/** is never unmaskable even with a reason",
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "macos")]
pub fn gui_smoke_path() -> Option<PathBuf> {
    let mut cands = vec![PathBuf::from(env!("OUT_DIR")).join("boxpi-gui-smoke")];
    if let Ok(e) = std::env::current_exe() {
        if let Some(d) = e.parent() {
            cands.push(d.join("boxpi-gui-smoke"));
        }
    }
    cands.into_iter().find(|p| p.is_file())
}

/// macOS-only second pass: AppKit window connection + own-view PNG screenshot.
/// With display != none it must connect to WindowServer and write a PNG; with
/// display = none it must fail closed (no WindowServer connection).
#[cfg(target_os = "macos")]
fn macos_gui_once(
    profile_name: &str,
    profile: &policy::Profile,
    patch: Option<&policy::AppOverride>,
    name: &str,
) -> Result<(), String> {
    let helper = match gui_smoke_path() {
        Some(h) => h,
        None => {
            println!("SKIP  macOS GUI/screenshot smoke          helper not built (see build.rs)");
            return Ok(());
        }
    };
    let key = format!("{name}:gui");
    let ov = Overrides { no_cwd_rw: patch.is_some(), ..Default::default() };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let dirs_probe = state::ensure_key_dirs(&key).map_err(|e| e.to_string())?;
    let out_path = dirs_probe.root.join("tmp").join("probe-gui.png");
    let cmd: Vec<OsString> = vec![helper.into_os_string(), out_path.clone().into_os_string()];
    let spec = policy::resolve(profile_name, profile, patch, &key, cmd, cwd, &ov)?;
    let dirs = state::ensure_key_dirs(&spec.key).map_err(|e| e.to_string())?;
    let _lock = state::lock(&spec.key)?;
    let (compiled, _guard) = crate::compile_with_runtime(&spec, &dirs)?;
    #[cfg(target_os = "macos")]
    let _fg = crate::SavedForeground::save();
    let mut cmd = std::process::Command::new(&compiled.program);
    if compiled.clear_env {
        cmd.env_clear();
    }
    cmd.args(&compiled.args);
    crate::apply_rlimits(&mut cmd, &spec);
    let out = cmd
        .output()
        .map_err(|e| format!("starting {}: {e}", compiled.program.display()))?;
    compiled.cleanup();
    let _ = std::fs::remove_file(&out_path);
    let txt = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let txt = txt.trim();
    let code = out.status.code().unwrap_or(-1);
    let summary = txt
        .lines()
        .filter(|l| !l.contains("_LSModifyNotification"))
        .collect::<Vec<_>>()
        .join(" | ");
    if profile.display != policy::Display::Off {
        if code != 0 {
            return Err(summary);
        }
        println!("PASS  macOS GUI window + own screenshot   {summary}");
    } else {
        if code == 0 {
            return Err(format!("WindowServer reachable with display=none: {summary}"));
        }
        if code != 2 {
            return Err(summary);
        }
        println!("PASS  macOS display=none fail closed      {summary}");
    }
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
#[allow(dead_code)]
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
#[cfg(target_os = "linux")]
fn check_limits(spec: &policy::Spec) {
    if spec.mem_max == 0 && spec.tasks_max == 0 && spec.cpu_quota == 0 {
        println!("INFO  cgroup limits                      unset (rlimits are checked in-box)");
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

#[cfg(not(target_os = "linux"))]
fn check_limits(spec: &policy::Spec) {
    if spec.mem_max == 0 && spec.tasks_max == 0 && spec.cpu_quota == 0 {
        println!("INFO  resource limits                     unset (add --mem/--tasks/--cpu)");
        return;
    }
    println!(
        "INFO  macOS resource limits               cgroup mem/tasks/cpu not available; RLIMIT_* + sampled RSS/tmp watchdog apply (checked in-box)"
    );
}

#[allow(dead_code)]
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

#[cfg(target_os = "linux")]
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
    #[cfg(target_os = "macos")]
    {
        return macos_batch(args);
    }
    #[cfg(target_os = "linux")]
    {
        linux_batch(args)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = args;
        Err("unsupported target OS".into())
    }
}

#[cfg(target_os = "linux")]
fn linux_batch(args: &[OsString]) -> Result<i32, String> {
    let mut expect_fsize = 0u64;
    let mut expect_nofile = 0u64;
    let mut expect_cpu = 0u64;
    let mut ro_probe: Option<PathBuf> = None;
    let mut cache_mode: Option<String> = None;
    let mut cache_marker: Option<String> = None;
    let mut cache_paths: Vec<PathBuf> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let s = args[i].to_string_lossy().to_string();
        match s.as_str() {
            "--expect-fsize" => {
                i += 1;
                expect_fsize = args.get(i).and_then(|v| v.to_string_lossy().parse().ok()).unwrap_or(0);
            }
            "--expect-nofile" => {
                i += 1;
                expect_nofile = args.get(i).and_then(|v| v.to_string_lossy().parse().ok()).unwrap_or(0);
            }
            "--expect-cpu" => {
                i += 1;
                expect_cpu = args.get(i).and_then(|v| v.to_string_lossy().parse().ok()).unwrap_or(0);
            }
            "--ro-probe" => {
                i += 1;
                ro_probe = args.get(i).map(PathBuf::from);
            }
            "--cache-probe-mode" => {
                i += 1;
                cache_mode = args.get(i).map(|v| v.to_string_lossy().to_string());
            }
            "--cache-probe-marker" => {
                i += 1;
                cache_marker = args.get(i).map(|v| v.to_string_lossy().to_string());
            }
            "--cache-probe-path" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cache_paths.push(PathBuf::from(v));
                }
            }
            _ => {}
        }
        i += 1;
    }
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
    // Check both the active state root (XDG_STATE_HOME aware) and the default
    // ~/.local/state/boxpi: a custom state root must not leave older keys visible.
    let mut roots = vec![home.join(".local/state/boxpi"), state::state_root()];
    roots.sort();
    roots.dedup();
    let mut leaks: Vec<String> = Vec::new();
    for p in &roots {
        if let Ok(mut rd) = std::fs::read_dir(p) {
            if rd.next().is_some() {
                leaks.push(format!("{} readable (LEAK)", p.display()));
            }
        }
    }
    let hidden_detail = if leaks.is_empty() {
        "0 entries".to_string()
    } else {
        leaks.join("; ")
    };
    c.check("overlay uppers hidden", leaks.is_empty(), &hidden_detail);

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

    // --- rlimits (set in the host pre_exec before bwrap) -------------------
    let rl = |res: libc::__rlimit_resource_t| -> (u64, u64) {
        let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if unsafe { libc::getrlimit(res, &mut r) } == 0 {
            (r.rlim_cur, r.rlim_max)
        } else {
            (u64::MAX, u64::MAX)
        }
    };
    let (core_cur, _) = rl(libc::RLIMIT_CORE);
    c.check("rlimit CORE=0", core_cur == 0, &format!("{core_cur}"));
    if expect_fsize > 0 {
        let (cur, _) = rl(libc::RLIMIT_FSIZE);
        c.check(
            "rlimit FSIZE",
            cur == expect_fsize,
            &format!("{cur} (expected {expect_fsize})"),
        );
    }
    if expect_nofile > 0 {
        let (cur, _) = rl(libc::RLIMIT_NOFILE);
        c.check(
            "rlimit NOFILE",
            cur == expect_nofile,
            &format!("{cur} (expected {expect_nofile})"),
        );
    }
    if expect_cpu > 0 {
        let (cur, _) = rl(libc::RLIMIT_CPU);
        c.check(
            "rlimit CPU",
            cur == expect_cpu,
            &format!("{cur}s (expected {expect_cpu}s)"),
        );
    }

    // --- ro view (reads host, writes stay in tmp-overlay) ------------------
    if let Some(ro) = &ro_probe {
        let read = std::fs::read(ro.join("keep.txt"));
        let (ok, detail) = match &read {
            Ok(b) => (
                b == RO_PROBE_BODY.as_bytes(),
                format!("{} bytes", b.len()),
            ),
            Err(e) => (
                false,
                e.raw_os_error().map(errname).unwrap_or_else(|| e.to_string()),
            ),
        };
        c.check("ro view reads host content", ok, &detail);
        let write_ok = std::fs::write(ro.join("keep.txt"), b"modified-inside-box\n").is_ok()
            && std::fs::write(ro.join("new.txt"), b"new-inside-box\n").is_ok();
        let local = std::fs::read(ro.join("keep.txt"))
            .map(|b| b == b"modified-inside-box\n")
            .unwrap_or(false);
        c.check("ro view writes stay local", write_ok && local, "tmp-overlay");
    }

    // --- package cache (host-visible shared vs host-hidden private) --------
    if let (Some(mode), Some(marker)) = (cache_mode.as_deref(), cache_marker.as_deref()) {
        if !cache_paths.is_empty() {
            use std::io::Write;
            let mut failed = Vec::new();
            for p in &cache_paths {
                let m = p.join(marker);
                let r = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&m)
                    .and_then(|mut f| f.write_all(CACHE_PROBE_BODY.as_bytes()));
                if let Err(e) = r {
                    failed.push(format!(
                        "{}: {}",
                        p.display(),
                        errname(e.raw_os_error().unwrap_or(0))
                    ));
                }
            }
            let detail = if failed.is_empty() {
                format!("{} dir(s)", cache_paths.len())
            } else {
                failed.join("; ")
            };
            c.check(&format!("cache={mode} write"), failed.is_empty(), &detail);
        }
    }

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


#[cfg(target_os = "macos")]
fn macos_batch(args: &[OsString]) -> Result<i32, String> {
    let mut expect_net_off = false;
    let mut expect_portals = false;
    let mut host_home = policy::home_dir();
    let mut state_root = state::state_root();
    let mut host_port: Option<u16> = None;
    let mut expect_fsize = 0u64;
    let mut expect_nofile = 0u64;
    let mut expect_cpu = 0u64;
    let mut expect_nproc = 0u64;
    let mut i = 0;
    while i < args.len() {
        let s = args[i].to_string_lossy().to_string();
        match s.as_str() {
            "--net-off" => expect_net_off = true,
            "--dbus-portals" => expect_portals = true,
            "--expect-fsize" => {
                i += 1;
                expect_fsize = args.get(i).and_then(|v| v.to_string_lossy().parse().ok()).unwrap_or(0);
            }
            "--expect-nofile" => {
                i += 1;
                expect_nofile = args.get(i).and_then(|v| v.to_string_lossy().parse().ok()).unwrap_or(0);
            }
            "--expect-cpu" => {
                i += 1;
                expect_cpu = args.get(i).and_then(|v| v.to_string_lossy().parse().ok()).unwrap_or(0);
            }
            "--expect-nproc" => {
                i += 1;
                expect_nproc = args.get(i).and_then(|v| v.to_string_lossy().parse().ok()).unwrap_or(0);
            }
            "--host-home" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    host_home = PathBuf::from(v);
                }
            }
            "--state-root" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    state_root = PathBuf::from(v);
                }
            }
            "--host-port" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    host_port = v.to_string_lossy().parse::<u16>().ok();
                }
            }
            _ => {}
        }
        i += 1;
    }

    let mut c = Checker {
        fail: 0,
        expect_net_off,
        expect_strict: false,
        expect_portals,
        seccomp_off: false,
        userns_allow: false,
    };
    let home = policy::home_dir();

    // --- reads that must work ---------------------------------------------
    let (ok, d) = read_ok(Path::new("/etc/passwd"));
    c.check("read /etc/passwd", ok && d != "0 bytes", &d);

    // --- writes that must fail --------------------------------------------
    let w = std::fs::OpenOptions::new().write(true).open("/etc/passwd").err();
    c.check(
        "write /etc/passwd",
        w.is_some(),
        &w.and_then(|e| e.raw_os_error()).map(errname).unwrap_or_default(),
    );

    let marker = host_home.join(format!(".boxpi-probe-write-{}", std::process::id()));
    let w = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&marker)
        .err();
    let created = marker.exists();
    if created {
        let _ = std::fs::remove_file(&marker);
    }
    c.check(
        "write real $HOME (must be read-only)",
        w.is_some() && !created,
        &w.and_then(|e| e.raw_os_error()).map(errname).unwrap_or_default(),
    );

    let bashrc = host_home.join(".bashrc");
    let w = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(&bashrc)
        .err();
    c.check(
        "write host ~/.bashrc (exec face)",
        w.is_some(),
        &w.and_then(|e| e.raw_os_error()).map(errname).unwrap_or_default(),
    );

    // --- secrets (denied, not blanked, on macOS) ---------------------------
    for rel in [".ssh", ".gnupg", ".aws", ".password-store"] {
        let p = host_home.join(rel);
        let rd = std::fs::read_dir(&p).map(|r| r.count());
        c.check(
            &format!("read host ~/{rel}"),
            matches!(rd, Ok(0) | Err(_)),
            &match &rd {
                Ok(n) => format!("{n} entries (LEAK)"),
                Err(e) => e.raw_os_error().map(errname).unwrap_or_default(),
            },
        );
    }

    // --- private home (dir-persist / ephemeral) ---------------------------
    if home != host_home {
        let f = home.join(format!(".boxpi-probe-{}", std::process::id()));
        let ok = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&f)
            .is_ok();
        let _ = std::fs::remove_file(&f);
        c.check(
            "private HOME writable (not real $HOME)",
            ok,
            &home.display().to_string(),
        );
    } else {
        let f = home.join(format!(".boxpi-probe-{}", std::process::id()));
        let w = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&f)
            .err();
        if f.exists() {
            let _ = std::fs::remove_file(&f);
        }
        c.check(
            "home=ro: real $HOME not writable",
            w.is_some(),
            &w.and_then(|e| e.raw_os_error()).map(errname).unwrap_or_default(),
        );
    }

    // --- boxpi state directory hidden --------------------------------------
    let (hidden, hidden_detail) = match std::fs::read_dir(&state_root) {
        Ok(mut it) => {
            let empty = it.next().is_none();
            (
                empty,
                if empty {
                    "0 entries".to_string()
                } else {
                    "readable (LEAK)".to_string()
                },
            )
        }
        Err(e) => (true, e.raw_os_error().map(errname).unwrap_or_default()),
    };
    c.check(
        "overlay uppers / state dir hidden",
        hidden,
        &hidden_detail,
    );
    let sf = state_root.join(format!("boxpi-probe-write-{}", std::process::id()));
    let w = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&sf)
        .err();
    if sf.exists() {
        let _ = std::fs::remove_file(&sf);
    }
    c.check(
        "write boxpi state dir",
        w.is_some(),
        &w.and_then(|e| e.raw_os_error()).map(errname).unwrap_or_default(),
    );

    // --- IPC --------------------------------------------------------------
    let run_user = format!("/run/user/{}", unsafe { libc::getuid() });
    let bus = PathBuf::from(&run_user).join("bus");
    if c.expect_portals {
        let envb = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok();
        match envb.as_deref() {
            Some(v) => c.check(
                "DBUS address points at proxy",
                v.contains("unix:path="),
                v,
            ),
            None => c.pass(
                "dbus=portals unavailable (fail-closed)",
                "macOS has no xdg-dbus-proxy / portal bus; no session bus granted",
            ),
        }
    } else {
        let connected = UnixStream::connect(&bus).is_ok();
        let env_set = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some();
        c.check(
            "session dbus masked",
            !connected && !env_set,
            &format!("{} env={env_set} connect={connected}", bus.display()),
        );
    }
    let mut reachable = Vec::new();
    for p in [
        PathBuf::from("/var/run/docker.sock"),
        host_home.join(".docker/run/docker.sock"),
        host_home.join(".orbstack/run/docker.sock"),
    ] {
        if UnixStream::connect(&p).is_ok() {
            reachable.push(p.display().to_string());
        }
    }
    c.check("container sockets unreachable", reachable.is_empty(), &reachable.join(","));

    // --- sudo -------------------------------------------------------------
    let sudo = Path::new("/usr/bin/sudo");
    let blocked = if sudo.exists() {
        std::process::Command::new(sudo)
            .arg("--version")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
    } else {
        true
    };
    c.check("sudo not executable", blocked, "");

    // --- env --------------------------------------------------------------
    let leaky: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| {
            let u = k.to_ascii_uppercase();
            u.contains("TOKEN") || u.contains("API_KEY") || u.contains("SECRET") || u.contains("PASSWORD")
        })
        .collect();
    c.check("no secret-ish env", leaky.is_empty(), &leaky.join(","));
    c.check(
        "SSH_AUTH_SOCK dropped",
        std::env::var_os("SSH_AUTH_SOCK").is_none(),
        "",
    );
    c.check(
        "CFFIXED_USER_HOME matches HOME",
        std::env::var("CFFIXED_USER_HOME").ok() == std::env::var("HOME").ok(),
        &std::env::var("CFFIXED_USER_HOME").unwrap_or_else(|_| "-".into()),
    );

    // --- rlimits (set in the host pre_exec before sandbox-exec) ------------
    let rl = |res: libc::c_int| -> (u64, u64) {
        let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if unsafe { libc::getrlimit(res, &mut r) } == 0 {
            (r.rlim_cur, r.rlim_max)
        } else {
            (u64::MAX, u64::MAX)
        }
    };
    let (core_cur, _) = rl(libc::RLIMIT_CORE);
    c.check("rlimit CORE=0", core_cur == 0, &format!("{core_cur}"));
    if expect_fsize > 0 {
        let (cur, _) = rl(libc::RLIMIT_FSIZE);
        c.check(
            "rlimit FSIZE",
            cur == expect_fsize,
            &format!("{cur} (expected {expect_fsize})"),
        );
    }
    if expect_nofile > 0 {
        let (cur, _) = rl(libc::RLIMIT_NOFILE);
        c.check(
            "rlimit NOFILE",
            cur == expect_nofile,
            &format!("{cur} (expected {expect_nofile})"),
        );
    }
    if expect_cpu > 0 {
        let (cur, _) = rl(libc::RLIMIT_CPU);
        c.check(
            "rlimit CPU",
            cur == expect_cpu,
            &format!("{cur}s (expected {expect_cpu}s)"),
        );
    }
    if expect_nproc > 0 {
        let (cur, _) = rl(libc::RLIMIT_NPROC);
        // The host user's process count changes by 1-2 between the host-side
        // estimate and the in-box check (`ps` itself), so allow a small drift.
        let ok = cur > 0 && cur != u64::MAX && cur.abs_diff(expect_nproc) <= 32;
        c.check(
            "rlimit NPROC",
            ok,
            &format!("{cur} (expected ~{expect_nproc}, per-UID baseline + tasks_max)"),
        );
    }

    // --- network ----------------------------------------------------------
    if let Some(port) = host_port {
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let reachable = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(300)).is_ok();
        if c.expect_net_off {
            c.check("net=none: localhost unreachable", !reachable, &addr.to_string());
        } else {
            c.check("net=host: localhost reachable", reachable, &addr.to_string());
        }
    } else if c.expect_net_off {
        let reachable = std::net::TcpStream::connect_timeout(
            &"127.0.0.1:7654".parse().unwrap(),
            std::time::Duration::from_millis(150),
        )
        .is_ok();
        c.check("net=none: localhost unreachable", !reachable, "127.0.0.1:7654");
    }

    println!(
        "INFO  Linux seccomp/userns/ptrace checks      skipped on macOS (seatbelt backend)"
    );
    println!(
        "INFO  hostname / pid namespace               not available on macOS (no namespaces)"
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
