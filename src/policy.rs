//! Policy model + resolution. This file is the *data* layer: profiles, default
//! mask tables, and the rules that turn an intent into a concrete Spec.
//!
//! Fail-closed rules encoded here:
//!   * unknown keys in a profile / app file are a hard error (`deny_unknown_fields`)
//!   * an app file may only *add* rw paths and masks, never remove a default mask
//!   * a path may not be both masked and granted rw

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HomeMode {
    Ro,
    OverlayEphemeral,
    OverlayPersist,
    DirPersist,
}

impl HomeMode {
    pub fn is_persistent(self) -> bool {
        matches!(self, HomeMode::OverlayPersist | HomeMode::DirPersist)
    }
    pub fn label(self) -> &'static str {
        match self {
            HomeMode::Ro => "ro",
            HomeMode::OverlayEphemeral => "overlay-ephemeral",
            HomeMode::OverlayPersist => "overlay-persist",
            HomeMode::DirPersist => "dir-persist",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Display {
    #[serde(rename = "none")]
    Off,
    Wayland,
    #[serde(rename = "wayland+x11")]
    WaylandX11,
}

impl Display {
    pub fn label(self) -> &'static str {
        match self {
            Display::Off => "none",
            Display::Wayland => "wayland",
            Display::WaylandX11 => "wayland+x11",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Dbus {
    #[serde(rename = "none")]
    Off,
    Portals,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Audio {
    #[serde(rename = "none")]
    Off,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Input {
    #[serde(rename = "none")]
    Off,
    Joystick,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Net {
    Host,
    #[serde(rename = "none")]
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SeccompMode {
    Std,
    Strict,
    /// Install no filter at all: for apps that bring their own sandbox (Chromium's
    /// namespace sandbox needs unshare/pivot_root/mount). Cost: a much larger kernel
    /// attack surface, see docs/boundary.md A15.
    Off,
}

/// Whether the box may create further user namespaces.
/// `deny` = pass `--disable-userns --assert-userns-disabled` (the default);
/// `allow` = let the application bring its own userns sandbox up (browsers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum UsernsMode {
    Deny,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Device {
    Gpu,
    GpuRender,
    Snd,
    Nvidia,
}

/// One profile as written on disk (`profiles/*.toml`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub home: HomeMode,
    pub display: Display,
    pub dbus: Dbus,
    pub audio: Audio,
    pub input: Input,
    pub net: Net,
    pub seccomp: SeccompMode,
    #[serde(default = "default_userns")]
    pub userns: UsernsMode,
    #[serde(default)]
    pub devices: Vec<Device>,
    #[serde(default)]
    pub rw: Vec<String>,
    /// additions only: defaults from `DEFAULT_MASK_READ` always apply
    #[serde(default)]
    pub mask_read: Vec<String>,
    /// `sudo` (default) or `none`
    #[serde(default = "default_mask_exec")]
    pub mask_exec: String,
    // ---- resource limits (0 / empty = unlimited) ----
    /// MemoryMax of the systemd scope, e.g. "2G"
    #[serde(default)]
    pub mem_max: String,
    /// TasksMax of the systemd scope (fork-bomb ceiling)
    #[serde(default)]
    pub tasks_max: u64,
    /// CPUQuota of the systemd scope (percent)
    #[serde(default)]
    pub cpu_quota: u32,
    /// Size of the tmpfs mounted on /tmp and /var/tmp, e.g. "512M"
    #[serde(default)]
    pub tmpfs_size: String,
    /// RLIMIT_FSIZE (largest single file; the baseline against filling the disk)
    #[serde(default)]
    pub fsize: String,
    /// RLIMIT_NOFILE
    #[serde(default)]
    pub nofile: u64,
}

/// "512M" / "2G" / a bare number -> bytes
pub fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(0);
    }
    let (num, mult) = match t.chars().last().unwrap().to_ascii_uppercase() {
        'K' => (&t[..t.len() - 1], 1024u64),
        'M' => (&t[..t.len() - 1], 1024 * 1024),
        'G' => (&t[..t.len() - 1], 1024 * 1024 * 1024),
        'T' => (&t[..t.len() - 1], 1024u64.pow(4)),
        _ => (t, 1),
    };
    num.trim()
        .parse::<u64>()
        .map(|n| n.saturating_mul(mult))
        .map_err(|_| format!("invalid size `{s}` (use 512M / 2G / a bare byte count)"))
}

fn default_mask_exec() -> String {
    "sudo".to_string()
}

fn default_userns() -> UsernsMode {
    UsernsMode::Deny
}

/// Per-app override (`apps/<name>.toml`). Deliberately cannot express "unmask".
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AppOverride {
    /// Optional: setting it means "this app was reviewed against this posture";
    /// a mismatch with the command line is refused
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub rw: Vec<String>,
    #[serde(default)]
    pub devices: Vec<Device>,
    #[serde(default)]
    pub mask_read: Vec<String>,
    /// Real (writable) bind, mounted **before** the masks: state is shared, yet
    /// individual files inside can still be masked
    #[serde(default)]
    pub passthrough: Vec<String>,
    /// App-scoped unmasking: must name concrete files, and identity material can
    /// never be unmasked
    #[serde(default)]
    pub narrow: Vec<String>,
    /// Why those paths are unmasked (mandatory whenever `narrow` is non-empty)
    #[serde(default)]
    pub reason: String,
    /// Extra environment variables (literals, never inherited from the host)
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
    /// Human-readable note (printed at launch; not part of the policy)
    #[serde(default)]
    pub note: String,
}

pub const BUILTIN_PROFILES: &[(&str, &str)] = &[
    ("game", include_str!("../profiles/game.toml")),
    ("agent-gui", include_str!("../profiles/agent-gui.toml")),
    ("browser", include_str!("../profiles/browser.toml")),
    ("productivity", include_str!("../profiles/productivity.toml")),
    ("agent", include_str!("../profiles/agent.toml")),
    ("untrusted", include_str!("../profiles/untrusted.toml")),
];

/// Secrets: content is blanked (`--ro-bind <empty>` for files, `--tmpfs` for dirs).
pub const DEFAULT_MASK_READ: &[&str] = &[
    "~/.ssh",
    "~/.gnupg",
    "~/.pki",
    "~/.aws",
    "~/.azure",
    "~/.config/gcloud",
    "~/.kube",
    "~/.netrc",
    "~/.git-credentials",
    "~/.password-store",
    "~/.local/share/keyrings",
    "~/.config/rclone",
    "~/.docker/config.json",
    "~/.config/gh/hosts.yml",
    "~/.npmrc",
    "~/.yarnrc.yml",
    "~/.pypirc",
    "~/.cargo/credentials.toml",
    "~/.config/git/credentials",
    "~/.pi/agent/auth.json",
    "~/.claude/.credentials.json",
    "~/.codex/auth.json",
    "~/.config/opencode*",
    "~/.cache/opencode-console",
    "~/.mozilla",
    "~/.config/BraveSoftware",
    "~/.config/chromium",
    "~/.steam/steam/config/ssfn*",
    "~/.local/share/Steam/config/loginusers.vdf",
    "~/.config/discord",
    "~/.local/share/TelegramDesktop/tdata",
    "~/.thunderbird",
    "~/.config/signal",
    "~/.bitcoin",
    "~/.electrum",
    "~/.bash_history",
    "~/.zsh_history",
    "~/.local/share/fish/fish_history",
    "~/.python_history",
    "~/.lesshst",
];

/// Exec surface (dirs): reads pass through, writes vanish into a tmpfs overlay.
pub const DEFAULT_MASK_EXEC_DIRS: &[&str] = &[
    "~/.config/fish/functions",
    "~/.config/environment.d",
    "~/.config/autostart",
    "~/.local/share/applications",
    "~/.config/systemd/user",
    "~/.local/share/systemd/user",
    "~/.local/share/kwin/scripts",
    "~/.config/sway",
    "~/.config/hypr",
    "~/.config/waybar",
    "~/.config/tmux",
    "~/.config/nvim",
    "~/.local/bin",
];

/// Exec surface (files): readable, writes fail with EROFS (loud on purpose).
pub const DEFAULT_MASK_EXEC_FILES: &[&str] = &[
    "~/.bashrc",
    "~/.bash_profile",
    "~/.bash_logout",
    "~/.zshrc",
    "~/.zshenv",
    "~/.zprofile",
    "~/.profile",
    "~/.config/fish/config.fish",
    "~/.gitconfig",
    "~/.ssh/config",
    "~/.cargo/config.toml",
    "~/.config/pip/pip.conf",
    "~/.npmrc",
    "~/.vimrc",
    "~/.xinitrc",
    "~/.tmux.conf",
    "~/.emacs.d/init.el",
];

pub const SUDO_BINARIES: &[&str] = &["/usr/bin/sudo", "/usr/bin/su", "/usr/bin/pkexec", "/usr/bin/doas"];

/// Never unmaskable via `narrow`: unmasking these hands over an identity.
fn hard_secret(p: &Path) -> bool {
    let s = p.to_string_lossy();
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name.starts_with("id_")
        || name.ends_with(".pem")
        || name.ends_with(".key")
        || name == "key4.db"
        || name == "logins.json"
        || s.contains("/private-keys-v1.d")
        || s.contains("/.password-store")
        || s.contains("/keyrings")
        || s.contains("/.aws/credentials")
        || s.contains("/.gnupg/")
}

#[derive(Debug, Default, Clone)]
pub struct Overrides {
    pub userns: Option<UsernsMode>,
    pub home: Option<HomeMode>,
    pub net: Option<Net>,
    pub display: Option<Display>,
    pub devices: Vec<Device>,
    pub ephemeral: bool,
    pub rw: Vec<String>,
    pub passthrough: Vec<String>,
    pub mem: Option<String>,
    pub tasks: Option<u64>,
    pub cpu: Option<u32>,
    pub no_limits: bool,
    pub cwd_rw: bool,
}

/// Fully resolved intent. Everything here is absolute; nothing is guessed later.
#[derive(Debug, Clone)]
pub struct Spec {
    pub profile: String,
    pub key: String,
    pub home: HomeMode,
    pub display: Display,
    pub dbus: Dbus,
    pub audio: Audio,
    pub input: Input,
    pub net: Net,
    pub seccomp: SeccompMode,
    pub userns: UsernsMode,
    pub devices: Vec<Device>,
    pub mask_read_dirs: Vec<PathBuf>,
    pub mask_read_files: Vec<PathBuf>,
    pub mask_exec_dirs: Vec<PathBuf>,
    pub mask_exec_files: Vec<PathBuf>,
    pub mask_exec_bins: Vec<PathBuf>,
    pub passthrough: Vec<PathBuf>,
    pub narrow: Vec<PathBuf>,
    /// When a narrow target sits inside a wholly-masked parent directory, bind it
    /// back (rw) after the mask has been applied
    pub narrow_rebind: Vec<PathBuf>,
    pub env_extra: Vec<(String, String)>,
    pub rw: Vec<PathBuf>,
    pub host_home: PathBuf,
    pub uid: u32,
    pub mem_max: u64,
    pub tasks_max: u64,
    pub cpu_quota: u32,
    pub tmpfs_size: u64,
    pub fsize: u64,
    pub nofile: u64,
    pub command: Vec<OsString>,
    pub cwd: PathBuf,
}

impl Spec {
    /// Paths whose writes are redirected to a tmpfs overlay (exec-face dirs) or
    /// blanked. Used by the summary printer.
    pub fn notes(&self) -> Vec<String> {
        let mut v = Vec::new();
        if !self.mask_read_files.is_empty() || !self.mask_read_dirs.is_empty() {
            v.push("masked paths are empty content inside the box (not missing)".to_string());
        }
        if !self.mask_exec_files.is_empty() {
            v.push("exec-surface files are readable, writes fail with EROFS (policy, not breakage)".to_string());
        }
        if !self.mask_exec_dirs.is_empty() {
            v.push("exec-surface directories are readable, writes vanish".to_string());
        }
        let mut lim = Vec::new();
        if self.mem_max > 0 {
            lim.push(format!("mem={}M", self.mem_max / 1024 / 1024));
        }
        if self.tasks_max > 0 {
            lim.push(format!("tasks={}", self.tasks_max));
        }
        if self.cpu_quota > 0 {
            lim.push(format!("cpu={}%", self.cpu_quota));
        }
        if self.tmpfs_size > 0 {
            lim.push(format!("tmpfs={}M", self.tmpfs_size / 1024 / 1024));
        }
        if self.fsize > 0 {
            lim.push(format!("fsize={}M", self.fsize / 1024 / 1024));
        }
        if !lim.is_empty() {
            v.push(format!("resource limits (systemd scope + rlimit): {}", lim.join(" ")));
        } else {
            v.push("resource limits: **none** (mem/tasks/cpu/tmpfs/fsize unset)".to_string());
        }
        if self.userns == UsernsMode::Allow {
            v.push(
                "userns=allow: the box may create more user namespaces (an app's own sandbox works), kernel attack surface grows"
                    .to_string(),
            );
        }
        if self.seccomp == SeccompMode::Off {
            v.push("seccomp=off: no syscall filtering (ptrace/keyctl etc. are usable)".to_string());
        }
        if self.display != Display::Off {
            v.push(
                "display=wayland => any process in the box can read the host clipboard and primary selection (A3, measured)"
                    .to_string(),
            );
        }
        for n in &self.narrow {
            v.push(format!(
                "unmasked (app scope, this key only): {} -- the file is readable/writable inside the box",
                n.display()
            ));
        }
        v
    }
}

pub fn home_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| "/root".into()))
}

pub fn tilde_expand(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        home_dir().join(rest)
    } else if p == "~" {
        home_dir()
    } else {
        PathBuf::from(p)
    }
}

/// Expand `~` and a trailing `*` glob (one level). Returns existing paths only.
/// Symlinks are resolved: bwrap refuses to mount on a symlink destination, and
/// masking the target is what actually hides the content.
pub fn expand(p: &str) -> Vec<PathBuf> {
    let pat = tilde_expand(p);
    let name = match pat.file_name().and_then(|s| s.to_str()) {
        Some(n) => n.to_string(),
        None => return Vec::new(),
    };
    if !name.contains('*') {
        return canonical(&pat).into_iter().collect();
    }
    let parent = match pat.parent() {
        Some(d) => d.to_path_buf(),
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&parent) {
        for e in rd.flatten() {
            let n = e.file_name();
            let n = match n.to_str() {
                Some(s) => s,
                None => continue,
            };
            if wildcard_eq(&name, n) {
                if let Some(c) = canonical(&parent.join(n)) {
                    out.push(c);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn canonical(p: &Path) -> Option<PathBuf> {
    match std::fs::symlink_metadata(p) {
        Ok(md) if md.file_type().is_symlink() => std::fs::canonicalize(p).ok(),
        Ok(_) => Some(p.to_path_buf()),
        Err(_) => None,
    }
}

/// Auto-granting these would undo a mask or re-expose a tmpfs'd mount.
fn risky_rw(p: &Path, home: &Path) -> bool {
    p == Path::new("/")
        || p == home
        || home.starts_with(p)
        || ["/tmp", "/var/tmp", "/dev", "/proc", "/run", "/sys"]
            .iter()
            .any(|x| p.starts_with(x))
}

fn wildcard_eq(pat: &str, s: &str) -> bool {
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return pat == s;
    }
    let mut rest = s;
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() {
            continue;
        }
        if i == 0 {
            if !rest.starts_with(p) {
                return false;
            }
            rest = &rest[p.len()..];
        } else if i == parts.len() - 1 {
            if !rest.ends_with(p) {
                return false;
            }
            return true;
        } else {
            match rest.find(p) {
                Some(idx) => rest = &rest[idx + p.len()..],
                None => return false,
            }
        }
    }
    true
}

pub fn config_dir() -> PathBuf {
    match std::env::var_os("XDG_CONFIG_HOME") {
        Some(x) if !x.is_empty() => PathBuf::from(x).join("boxpi"),
        _ => home_dir().join(".config/boxpi"),
    }
}

pub fn load_profile(name: &str) -> Result<Profile, String> {
    let user = config_dir().join("profiles").join(format!("{name}.toml"));
    if user.exists() {
        let text = std::fs::read_to_string(&user).map_err(|e| format!("{}: {e}", user.display()))?;
        return toml::from_str(&text).map_err(|e| format!("{}: {e}", user.display()));
    }
    let builtin = BUILTIN_PROFILES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, t)| *t)
        .ok_or_else(|| {
            format!(
                "unknown profile `{name}` (built-in: {}; or write it to {})",
                BUILTIN_PROFILES.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", "),
                user.display()
            )
        })?;
    toml::from_str(builtin).map_err(|e| format!("built-in profile {name}: {e}"))
}

/// Look up `apps/<name>.toml`, then `apps/<sanitized name>.toml`.
pub fn load_app(name: &str) -> Result<Option<AppOverride>, String> {
    let dir = config_dir().join("apps");
    let mut cands = vec![dir.join(format!("{name}.toml"))];
    let s = crate::state::sanitize(name);
    if s != name {
        cands.push(dir.join(format!("{s}.toml")));
    }
    for p in cands {
        if !p.exists() {
            continue;
        }
        let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let app: AppOverride = toml::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
        return Ok(Some(app));
    }
    Ok(None)
}

pub fn resolve(
    profile_name: &str,
    profile: &Profile,
    app: Option<&AppOverride>,
    key: &str,
    command: Vec<OsString>,
    cwd: PathBuf,
    ov: &Overrides,
) -> Result<Spec, String> {
    let host_home = home_dir();
    let mut home = profile.home;
    if ov.ephemeral {
        home = HomeMode::OverlayEphemeral;
    }
    if let Some(h) = ov.home {
        home = h;
    }
    let net = ov.net.unwrap_or(profile.net);
    let display = ov.display.unwrap_or(profile.display);
    let userns = ov.userns.unwrap_or(profile.userns);

    // ---- masks ------------------------------------------------------------
    let mut read_pats: BTreeSet<&str> = DEFAULT_MASK_READ.iter().copied().collect();
    for p in profile.mask_read.iter().chain(app.map(|a| a.mask_read.iter()).into_iter().flatten()) {
        read_pats.insert(p.as_str());
    }

    let mut mask_read_dirs = Vec::new();
    let mut mask_read_files = Vec::new();
    for pat in read_pats {
        for p in expand(pat) {
            if p.is_dir() {
                mask_read_dirs.push(p);
            } else {
                mask_read_files.push(p);
            }
        }
    }

    let mut mask_exec_dirs = Vec::new();
    let mut mask_exec_files = Vec::new();
    for pat in DEFAULT_MASK_EXEC_DIRS {
        for p in expand(pat) {
            if p.is_dir() {
                mask_exec_dirs.push(p);
            }
        }
    }
    // `~/.ssh/config` only exists when the user has one; DEFAULT list is best-effort
    for pat in DEFAULT_MASK_EXEC_FILES {
        for p in expand(pat) {
            if p.is_file() {
                mask_exec_files.push(p);
            }
        }
    }

    let mask_exec_bins = if profile.mask_exec.eq_ignore_ascii_case("none") {
        Vec::new()
    } else if profile.mask_exec.eq_ignore_ascii_case("sudo") {
        SUDO_BINARIES
            .iter()
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .collect()
    } else {
        return Err(format!(
            "profile `{profile_name}`: mask_exec = \"{}\" is invalid (accepts \"sudo\" | \"none\")",
            profile.mask_exec
        ));
    };

    // ---- writable grants --------------------------------------------------
    let mut rw: BTreeSet<PathBuf> = BTreeSet::new();
    for p in profile
        .rw
        .iter()
        .chain(app.map(|a| a.rw.iter()).into_iter().flatten())
        .chain(ov.rw.iter())
    {
        for x in expand(p) {
            rw.insert(x);
        }
    }
    if ov.cwd_rw || profile_name == "agent" {
        if risky_rw(&cwd, &host_home) {
            eprintln!(
                "boxpi: not taking rw from {} automatically (that would re-expose /tmp, /run or all of $HOME)",
                cwd.display()
            );
        } else {
            rw.insert(cwd.clone());
        }
    }

    let mut devices: Vec<Device> = profile.devices.clone();
    for d in app.map(|a| a.devices.clone()).unwrap_or_default().iter().chain(ov.devices.iter()) {
        if !devices.contains(d) {
            devices.push(*d);
        }
    }

    // ---- narrow: app-scoped unmasking -------------------------------------
    // Rules (see docs/boundary.md §6.6): name concrete files, require a reason,
    // identity material is never unmaskable, and only `mask_read` can be undone
    // (the exec surface stays read-only no matter what).
    let mut narrow: Vec<PathBuf> = Vec::new();
    let mut narrow_rebind: Vec<PathBuf> = Vec::new();
    if let Some(a) = app {
        if !a.narrow.is_empty() {
            if a.reason.trim().is_empty() {
                return Err(format!(
                    "app `{key}`: `narrow` requires a `reason` (why must these paths be unmasked)"
                ));
            }
            for pat in &a.narrow {
                for p in expand(pat) {
                    if hard_secret(&p) {
                        return Err(format!(
                            "refusing narrow {}: private keys / keychains are never unmaskable (hard blacklist)",
                            p.display()
                        ));
                    }
                    if mask_exec_dirs.contains(&p) || mask_exec_files.contains(&p) {
                        return Err(format!(
                            "refusing narrow {}: only secret-read masks can be undone; the exec surface stays read-only",
                            p.display()
                        ));
                    }
                    let before = mask_read_dirs.len() + mask_read_files.len();
                    mask_read_dirs.retain(|x| x != &p);
                    mask_read_files.retain(|x| x != &p);
                    if mask_read_dirs.len() + mask_read_files.len() == before {
                        // Not in the list: either it is covered by a wholly-masked parent
                        // (so it must be bound back), or nothing masked it in the first place
                        if mask_read_dirs.iter().any(|d| p.starts_with(d)) {
                            narrow_rebind.push(p.clone());
                        } else {
                            eprintln!("boxpi: narrow {} was not masked anyway (harmless)", p.display());
                        }
                    }
                    narrow.push(p);
                }
            }
        }
    }

    // ---- passthrough: real bind of host state, mounted before masks --------
    let mut passthrough: Vec<PathBuf> = Vec::new();
    for p in app
        .map(|a| a.passthrough.iter())
        .into_iter()
        .flatten()
        .chain(ov.passthrough.iter())
    {
        for x in expand(p) {
            if x == host_home || host_home.starts_with(&x) {
                return Err(format!(
                    "passthrough cannot be $HOME or an ancestor of it ({}): that disables the overlay",
                    x.display()
                ));
            }
            passthrough.push(x);
        }
    }
    passthrough.sort();
    passthrough.dedup();

    // ---- extra env from the app file (literals, never inherited) ----------
    let mut env_extra: Vec<(String, String)> = Vec::new();
    if let Some(a) = app {
        for (k, v) in &a.env {
            let ku = k.to_ascii_uppercase();
            if ku.starts_with("LD_") || ku.starts_with("DYLD_") || ku == "BASH_ENV" || ku == "ENV" {
                return Err(format!(
                    "app `{key}`: env may not set {k} (it can hijack dynamic linking / startup)"
                ));
            }
            let val = if let Some(rest) = v.strip_prefix("~/") {
                host_home.join(rest).display().to_string()
            } else {
                v.clone()
            };
            env_extra.push((k.clone(), val));
        }
    }

    // ---- conflict check ---------------------------------------------------
    let masked: BTreeSet<&PathBuf> = mask_read_dirs
        .iter()
        .chain(mask_read_files.iter())
        .chain(mask_exec_dirs.iter())
        .chain(mask_exec_files.iter())
        .collect();
    for p in &rw {
        if masked.contains(p) {
            return Err(format!(
                "policy conflict: {} is both masked and granted rw (unmasking means editing the profile, not the command line)",
                p.display()
            ));
        }
    }

    let uid = unsafe { libc::getuid() };
    let (mut mem_max, mut tmpfs_size, mut fsize, mut tasks_max, mut cpu_quota, mut nofile) = (
        parse_size(ov.mem.as_deref().unwrap_or(&profile.mem_max))?,
        parse_size(&profile.tmpfs_size)?,
        parse_size(&profile.fsize)?,
        ov.tasks.unwrap_or(profile.tasks_max),
        ov.cpu.unwrap_or(profile.cpu_quota),
        profile.nofile,
    );
    if ov.no_limits {
        mem_max = 0;
        tmpfs_size = 0;
        fsize = 0;
        tasks_max = 0;
        cpu_quota = 0;
        nofile = 0;
    }

    Ok(Spec {
        profile: profile_name.to_string(),
        key: key.to_string(),
        home,
        display,
        dbus: profile.dbus,
        audio: profile.audio,
        input: profile.input,
        net,
        seccomp: profile.seccomp,
        userns,
        devices,
        mask_read_dirs,
        mask_read_files,
        mask_exec_dirs,
        mask_exec_files,
        mask_exec_bins,
        passthrough,
        narrow,
        narrow_rebind,
        env_extra,
        rw: rw.into_iter().collect(),
        host_home,
        uid,
        mem_max,
        tasks_max,
        cpu_quota,
        tmpfs_size,
        fsize,
        nofile,
        command,
        cwd,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("boxpi-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn base_profile() -> Profile {
        // Look the profile up by name: indexing into BUILTIN_PROFILES silently
        // picks the wrong profile whenever the table is reordered.
        let (_, text) = BUILTIN_PROFILES
            .iter()
            .find(|(n, _)| *n == "agent")
            .expect("agent profile is built in");
        toml::from_str(text).unwrap()
    }

    #[test]
    fn hard_secret_covers_identities() {
        assert!(hard_secret(Path::new("/home/x/.ssh/id_ed25519")));
        assert!(hard_secret(Path::new("/home/x/.ssh/id_rsa.pem")));
        assert!(hard_secret(Path::new("/home/x/key.pem")));
        assert!(hard_secret(Path::new("/home/x/.gnupg/private-keys-v1.d/abc.key")));
        assert!(hard_secret(Path::new("/home/x/.password-store/a.gpg")));
        assert!(hard_secret(Path::new("/home/x/.local/share/keyrings/login.keyring")));
        assert!(hard_secret(Path::new("/home/x/.aws/credentials")));
        assert!(hard_secret(Path::new("/home/x/.mozilla/key4.db")));
        // Credentials/config files are not on the hard blacklist (app scope + reason govern them)
        assert!(!hard_secret(Path::new("/home/x/.pi/agent/auth.json")));
        assert!(!hard_secret(Path::new("/home/x/.cache/opencode-console/config.json")));
    }

    #[test]
    fn narrow_removes_mask_and_rejects_hard() {
        let d = scratch("narrow");
        let secret = d.join("auth.json");
        let key = d.join("id_test");
        std::fs::write(&secret, "x").unwrap();
        std::fs::write(&key, "x").unwrap();

        let mut p = base_profile();
        p.mask_read = vec![d.display().to_string()];
        let ov = Overrides::default();
        let cmd = vec!["/bin/true".into()];

        // no reason -> refused
        let bad = AppOverride {
            profile: "agent".into(),
            narrow: vec![secret.display().to_string()],
            ..Default::default()
        };
        assert!(resolve("agent", &p, Some(&bad), "k", cmd.clone(), d.clone(), &ov).is_err());

        // with a reason -> applied, and the file is no longer masked
        let good = AppOverride {
            reason: "test".into(),
            ..bad.clone()
        };
        let spec = resolve("agent", &p, Some(&good), "k", cmd.clone(), d.clone(), &ov).unwrap();
        assert_eq!(spec.narrow, vec![secret.clone()]);
        // the parent dir stays masked as a whole, but this file is bound back afterwards
        assert!(spec.mask_read_dirs.contains(&d));
        assert_eq!(spec.narrow_rebind, vec![secret.clone()]);

        // private key -> refused
        let hard = AppOverride {
            narrow: vec![key.display().to_string()],
            ..good
        };
        assert!(resolve("agent", &p, Some(&hard), "k", cmd, d.clone(), &ov).is_err());

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn passthrough_rejects_home() {
        let p = base_profile();
        let ov = Overrides {
            passthrough: vec!["~".into()],
            ..Default::default()
        };
        let err = resolve("agent", &p, None, "k", vec!["/bin/true".into()], home_dir(), &ov);
        assert!(err.is_err());
    }

    #[test]
    fn wildcard() {
        assert!(wildcard_eq("opencode*", "opencode"));
        assert!(wildcard_eq("opencode*", "opencode-cli"));
        assert!(!wildcard_eq("opencode*", "xopencode"));
        assert!(wildcard_eq("ssfn*", "ssfn1234"));
        assert!(wildcard_eq("a*b*c", "axxbyyc"));
        assert!(!wildcard_eq("a*b*c", "axxbyy"));
    }

    #[test]
    fn builtin_profiles_parse() {
        for (name, text) in BUILTIN_PROFILES {
            let p: Profile = toml::from_str(text).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(!p.mask_exec.is_empty());
        }
    }

    #[test]
    fn unknown_key_fails_closed() {
        let bad = "home = \"ro\"\ndisplay = \"none\"\ndbus = \"none\"\naudio = \"none\"\ninput = \"none\"\nnet = \"host\"\nseccomp = \"std\"\nallow_ssh = true\n";
        assert!(toml::from_str::<Profile>(bad).is_err());
    }
}
