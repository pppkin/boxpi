//! Policy model + resolution. This file is the *data* layer: profiles, default
//! mask tables, and the rules that turn an intent into a concrete Spec.
//!
//! Fail-closed rules encoded here:
//!   * unknown keys in a profile / app / env file are a hard error (`deny_unknown_fields`)
//!   * an app file may only *add* rw paths and masks, never remove a default mask
//!   * an environment file uses the same additive schema, but owns one persist key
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
/// Where package-manager caches go. `private` (default) keeps writes inside
/// the sandbox's own upper/private HOME; `shared` mounts an allowlist of host
/// package caches through `passthrough` semantics (host-visible, before masks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CacheMode {
    Private,
    Shared,
}

impl Default for CacheMode {
    fn default() -> Self {
        CacheMode::Private
    }
}

impl CacheMode {
    pub fn label(self) -> &'static str {
        match self {
            CacheMode::Private => "private",
            CacheMode::Shared => "shared",
        }
    }
}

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
    /// Package caches: `private` (default) or `shared` (host package caches
    /// allowlisted in SHARED_CACHE_DIRS, mounted before masks)
    #[serde(default)]
    pub cache: CacheMode,
    #[serde(default = "default_userns")]
    pub userns: UsernsMode,
    #[serde(default)]
    pub devices: Vec<Device>,
    /// Allocate PTYs (terminal multiplexers like tmux) and allow unix-socket
    /// outbound connections inside the box's own private dirs. Opt-in, default off.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pty: bool,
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
    /// Per-process CPU time limit in seconds (RLIMIT_CPU; 0 = unlimited)
    #[serde(default)]
    pub cpu_time: u64,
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

fn is_false(b: &bool) -> bool {
    !*b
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
    /// Read-only host view (lives under the private HOME): readable host
    /// content, writes are neutralised (tmp-overlay on Linux, symlink + deny on
    /// macOS) unless a nested `rw`/`narrow` grants a specific child path
    #[serde(default)]
    pub ro: Vec<String>,
    /// App-scoped unmasking: must name concrete files, and identity material can
    /// never be unmasked
    #[serde(default)]
    pub narrow: Vec<String>,
    /// macOS mach-lookup global service names this app needs (e.g. CoreDevice /
    /// CoreSimulator / usbmuxd for device discovery). Add-only and exact:
    /// hard-denied services are refused, no wildcards in this field.
    #[serde(default)]
    pub mach: Vec<String>,
    /// macOS mach-lookup name prefixes (must end with `.`); refused when the
    /// prefix would cover a hard-denied service.
    #[serde(default)]
    pub mach_prefixes: Vec<String>,
    /// Additive opt-in: allow PTY allocation (`/dev/ptmx` + slave `/dev/ttysNNN`)
    /// and unix-socket outbound connections inside the box's private dirs
    /// (needed by tmux and other terminal multiplexers)
    #[serde(default)]
    pub pty: bool,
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

/// Named environment (`envs/<name>.toml`). This is deliberately the same
/// additive grant schema as an [`AppOverride`], except `profile` is required
/// and selects the security posture. The environment name is the persist key
/// (`<profile>:<name>`), so every command entered through it shares one HOME.
///
/// It cannot unmask: validation goes through the exact same `resolve()` path as
/// an app patch (hard-secret `narrow`, mach blacklist, protected grants).
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct EnvFile {
    /// Security posture to layer the grants on (required).
    pub profile: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rw: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<Device>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mask_read: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passthrough: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ro: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub narrow: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mach: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mach_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub pty: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub env: std::collections::BTreeMap<String, String>,
}

impl EnvFile {
    /// Convert to the additive patch `resolve()` consumes.
    pub fn grants(&self) -> AppOverride {
        AppOverride {
            profile: self.profile.clone(),
            rw: self.rw.clone(),
            devices: self.devices.clone(),
            mask_read: self.mask_read.clone(),
            passthrough: self.passthrough.clone(),
            ro: self.ro.clone(),
            narrow: self.narrow.clone(),
            mach: self.mach.clone(),
            mach_prefixes: self.mach_prefixes.clone(),
            pty: self.pty,
            reason: self.reason.clone(),
            env: self.env.clone(),
            note: self.note.clone(),
        }
    }

    /// Seed an environment from an existing `apps/<name>.toml` (migration path).
    pub fn from_app(profile: &str, app: &AppOverride) -> Self {
        Self {
            profile: profile.to_string(),
            rw: app.rw.clone(),
            devices: app.devices.clone(),
            mask_read: app.mask_read.clone(),
            passthrough: app.passthrough.clone(),
            ro: app.ro.clone(),
            narrow: app.narrow.clone(),
            mach: app.mach.clone(),
            mach_prefixes: app.mach_prefixes.clone(),
            pty: app.pty,
            reason: app.reason.clone(),
            note: app.note.clone(),
            env: app.env.clone(),
        }
    }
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
    // Mask fish's whole data dir, not just the history file: a file-level
    // mask is a bind-mount point, and fish 4 saves history atomically via
    // temp-file + rename(2), which fails EBUSY on a mount point after every
    // command. A tmpfs directory keeps history empty/private and writable.
    "~/.local/share/fish",
    "~/.python_history",
    "~/.lesshst",
];

/// macOS-specific secret stores (keychain, browser profiles, messages) that the
/// Linux list does not cover. Only expanded on macOS; missing paths are skipped.
#[cfg(target_os = "macos")]
pub const DEFAULT_MASK_READ_MACOS: &[&str] = &[
    "~/Library/Keychains",
    "~/Library/Safari",
    "~/Library/Messages",
    "~/Library/Mail",
    "~/Library/Cookies",
    "~/Library/Application Support/Google/Chrome",
    "~/Library/Application Support/Chromium",
    "~/Library/Application Support/BraveSoftware",
    "~/Library/Application Support/Firefox",
    "~/Library/Application Support/Mozilla",
    "~/Library/Application Support/Signal",
    "~/Library/Application Support/discord",
    "~/Library/Application Support/Telegram Desktop",
    "~/Library/Application Support/Slack",
    "~/Library/Application Support/Bitcoin",
    "~/Library/Application Support/Electrum",
    "~/Library/Application Support/Claude",
    "~/Library/Application Support/Code/User/globalStorage",
    "~/Library/Application Support/Cursor/User/globalStorage",
    "~/Library/Application Support/opencode*",
    "~/Library/Application Support/com.apple.TCC",
    "~/Library/Caches/opencode-console",
];

/// macOS-specific user persistence surface (launchd user agents).
#[cfg(target_os = "macos")]
pub const DEFAULT_MASK_EXEC_DIRS_MACOS: &[&str] = &["~/Library/LaunchAgents"];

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

/// Package-manager caches shared when `cache = "shared"`. Deliberately *not*
/// the whole `~/.cache`: credential-bearing caches (e.g. opencode-console) and
/// arbitrary app caches stay private. Entries that do not exist are skipped.
pub const SHARED_CACHE_DIRS: &[&str] = &[
    "~/.cache/pip",
    "~/.cache/uv",
    "~/.cache/node-gyp",
    "~/.cache/yarn",
    "~/.cache/pnpm",
    "~/.cache/electron",
    "~/.cache/electron-gyp",
    "~/.cache/go-build",
    "~/.cache/Homebrew",
    "~/.npm/_cacache",
    "~/.npm/_npx",
    "~/.cargo/registry",
    "~/.cargo/git",
    "~/.bun/install/cache",
    "~/.local/share/pnpm/store",
    "~/go/pkg/mod",
    "~/Library/Caches/Homebrew",
    "~/Library/Caches/pnpm",
    "~/Library/Caches/go-build",
    "~/Library/pnpm/store",
];

/// Never unmaskable via `narrow`: unmasking anything in these trees hands over
/// an identity, browser profile, keychain or credential store. Checking any
/// ancestor component (not only the leaf filename) prevents `narrow` from
/// opening `~/.ssh/config` or a nested credential file.
pub(crate) fn hard_secret(p: &Path) -> bool {
    let s = p.to_string_lossy();
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    // Directory roots themselves (e.g. the literal path `~/.ssh` before a
    // trailing slash exists) are also hard secrets: narrowing anything below
    // them is forbidden even when the leaf filename is benign or the directory
    // is reached through a symlink.
    let parts: Vec<&str> = p
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(x) => x.to_str(),
            _ => None,
        })
        .collect();
    if parts.iter().any(|c| {
        matches!(
            *c,
            ".ssh"
                | ".gnupg"
                | ".aws"
                | ".azure"
                | ".kube"
                | ".pki"
                | ".password-store"
                | ".mozilla"
                | ".thunderbird"
                | ".bitcoin"
                | ".electrum"
                | "keyrings"
                | "private-keys-v1.d"
        )
    }) || parts.windows(2).any(|w| {
        matches!(
            w,
            [".config", "gh"]
                | [".config", "gcloud"]
                | [".config", "rclone"]
                | [".config", "discord"]
                | [".config", "signal"]
        )
    })
    {
        return true;
    }
    if name.starts_with("id_")
        || name.ends_with(".pem")
        || name.ends_with(".key")
        || name == "key4.db"
        || name == "logins.json"
        || s.contains("/private-keys-v1.d/")
        || s.contains("/.password-store/")
        || s.contains("/keyrings/")
        || s.contains("/.aws/credentials")
        || s.contains("/.gnupg/")
        || s.contains("/.config/gh/")
        || s.contains("/.config/gcloud/")
        || s.contains("/.config/rclone/")
        || s.contains("/.config/git/credentials")
        || s.contains("/.docker/config.json")
        || s.contains("/.ssh/")
        || s.contains("/.steam/steam/config/")
        || s.contains("/.local/share/Steam/config/")
        || s.contains("/.local/share/TelegramDesktop/tdata")
        || s.contains("/Library/Keychains/")
        || s.contains("/Library/Safari/")
        || s.contains("/Library/Messages/")
        || s.contains("/Library/Mail/")
        || s.contains("/Library/Cookies/")
        || s.contains("/Library/Application Support/Google/Chrome/")
        || s.contains("/Library/Application Support/Firefox/")
        || s.contains("/Library/Application Support/Chromium/")
        || s.contains("/Library/Application Support/BraveSoftware/")
        || s.contains("/Library/Application Support/Mozilla/")
        || s.contains("/Library/Application Support/Signal/")
        || s.contains("/Library/Application Support/discord/")
        || s.contains("/Library/Application Support/Telegram Desktop/")
        || s.contains("/Library/Application Support/Slack/")
        || s.contains("/Library/Application Support/Bitcoin/")
        || s.contains("/Library/Application Support/Electrum/")
        || s.contains("/Library/Application Support/Claude/")
    {
        return true;
    }
    p.components().any(|c| {
        matches!(
            c.as_os_str().to_str(),
            Some(
                ".ssh"
                    | ".gnupg"
                    | ".aws"
                    | ".azure"
                    | ".pki"
                    | ".kube"
                    | ".password-store"
                    | ".docker"
                    | ".mozilla"
                    | ".thunderbird"
                    | ".bitcoin"
                    | ".electrum"
                    | "keyrings"
                    | "BraveSoftware"
                    | "chromium"
                    | "TelegramDesktop"
                    | "discord"
                    | "signal"
            )
        )
    })
}

/// macOS mach services that `apps/<app>.toml` may **never** grant. These are
/// the lateral-control / secret daemons: clipboard, keychain/securityd, TCC and
/// the window server (which the profile `display` axis owns, not an app patch).
/// A prefix grant that would cover any of these is refused too.
pub const HARD_DENY_MACH: &[&str] = &[
    "com.apple.pasteboard.1",
    "com.apple.securityd",
    "com.apple.securityd.xpc",
    "com.apple.security.authtrampoline",
    "com.apple.windowserver.active",
    "com.apple.TCC",
    "com.apple.authd",
    "com.apple.system.loginwindow",
    "com.apple.system.DirectoryService",
];
pub const HARD_DENY_MACH_PREFIXES: &[&str] = &["com.apple.securityd.", "com.apple.TCC."];

/// True when a mach global name is on the hard blacklist (exact or under a
/// hard-denied prefix).
pub fn hard_deny_mach(name: &str) -> bool {
    HARD_DENY_MACH.iter().any(|d| name == *d)
        || HARD_DENY_MACH_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// mach service names are interpolated into SBPL; accept only a safe charset
/// (Xcode uses `@` in some notification names) so a patch cannot inject rules.
pub fn valid_mach_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@')
        })
        && s != "."
        && s != ".."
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
    pub ro: Vec<String>,
    pub mem: Option<String>,
    pub tasks: Option<u64>,
    pub cpu: Option<u32>,
    pub cpu_time: Option<u64>,
    pub no_limits: bool,
    pub cwd_rw: bool,
    /// Named environments are workspace-stable: `enter` does not auto-grant the
    /// shell's current directory (a `~` launch or random cd must not widen the
    /// box). `--cwd-rw` / `--rw PATH` opt in explicitly.
    pub no_cwd_rw: bool,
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
    pub cache: CacheMode,
    pub userns: UsernsMode,
    pub devices: Vec<Device>,
    pub mask_read_dirs: Vec<PathBuf>,
    pub mask_read_files: Vec<PathBuf>,
    pub mask_exec_dirs: Vec<PathBuf>,
    pub mask_exec_files: Vec<PathBuf>,
    pub mask_exec_bins: Vec<PathBuf>,
    pub passthrough: Vec<PathBuf>,
    /// Read-only host views (app `ro`): readable, host writes never land.
    pub ro: Vec<PathBuf>,
    /// Host package cache dirs mounted through passthrough semantics when
    /// `cache = "shared"` (before the masks, so credential masks still win).
    pub shared_caches: Vec<PathBuf>,
    pub narrow: Vec<PathBuf>,
    /// When a narrow target sits inside a wholly-masked parent directory, bind it
    /// back (rw) after the mask has been applied
    pub narrow_rebind: Vec<PathBuf>,
    /// macOS mach-lookup global services granted by this app patch (add-only,
    /// never a hard-denied service)
    pub mach: Vec<String>,
    /// macOS mach-lookup global-name prefixes granted by this app patch
    pub mach_prefixes: Vec<String>,
    /// Opt-in pty + box-private unix socket capability (terminal multiplexers)
    pub pty: bool,
    pub env_extra: Vec<(String, String)>,
    pub rw: Vec<PathBuf>,
    /// rw paths that were added automatically from the cwd by a profile.
    pub auto_rw: Vec<PathBuf>,
    pub host_home: PathBuf,
    pub uid: u32,
    pub mem_max: u64,
    pub tasks_max: u64,
    pub cpu_quota: u32,
    pub cpu_time: u64,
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
        let macos = cfg!(target_os = "macos");
        if !self.ro.is_empty() {
            v.push(format!(
                "read-only host views (writes {} unless a deeper rw/narrow applies): {}",
                if macos { "fail with EPERM" } else { "vanish into a tmp-overlay" },
                self.ro
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
        if self.cache == CacheMode::Shared {
            if self.shared_caches.is_empty() {
                v.push("cache=shared: no existing package cache directories found (nothing shared)".to_string());
            } else {
                v.push(format!(
                    "shared package caches (host-writable, profile cache=shared): {}",
                    self.shared_caches
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(" ")
                ));
            }
        }
        if !self.mask_read_files.is_empty() || !self.mask_read_dirs.is_empty() {
            if macos {
                v.push("masked paths are unreadable (EPERM) inside the box (macOS seatbelt: deny, not blank)".to_string());
            } else {
                v.push("masked paths are empty content inside the box (not missing)".to_string());
            }
        }
        if !self.mask_exec_files.is_empty() {
            if macos {
                v.push("exec-surface files are readable, writes fail with EPERM (policy, not breakage)".to_string());
            } else {
                v.push("exec-surface files are readable, writes fail with EROFS (policy, not breakage)".to_string());
            }
        }
        if !self.mask_exec_dirs.is_empty() {
            if macos {
                v.push("exec-surface directories are readable, writes fail with EPERM".to_string());
            } else {
                v.push("exec-surface directories are readable, writes vanish".to_string());
            }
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
        if self.cpu_time > 0 {
            lim.push(format!("cpu_time={}s", self.cpu_time));
        }
        if self.tmpfs_size > 0 {
            lim.push(format!("tmpfs={}M", self.tmpfs_size / 1024 / 1024));
        }
        if self.fsize > 0 {
            lim.push(format!("fsize={}M", self.fsize / 1024 / 1024));
        }
        if !lim.is_empty() {
            if macos {
                v.push(format!(
                    "resource limits requested (see backend notes for what Seatbelt can enforce): {}",
                    lim.join(" ")
                ));
            } else {
                v.push(format!("resource limits (systemd scope + rlimit): {}", lim.join(" ")));
            }
        } else {
            v.push("resource limits: **none** (mem/tasks/cpu/tmpfs/fsize unset)".to_string());
        }
        if !macos {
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
        }
        for n in &self.narrow {
            v.push(format!(
                "unmasked (app scope, this key only): {} -- the file is readable/writable inside the box",
                n.display()
            ));
        }
        if self.pty {
            if macos {
                v.push(
                    "pty: /dev/ptmx + /dev/ttysNNN write/ioctl granted; unix-socket outbound inside the box's private HOME/TMPDIR/XDG_RUNTIME_DIR allowed (terminal multiplexers). Existing host /dev/ttys* share the path space; host tmux/docker sockets stay denied"
                        .to_string(),
                );
            } else {
                v.push(
                    "pty: unix-socket outbound inside the box's private HOME/TMPDIR/XDG_RUNTIME_DIR allowed (terminal multiplexers); /dev/ptmx comes from bwrap --dev /dev"
                        .to_string(),
                );
            }
        }
        if !self.mach.is_empty() || !self.mach_prefixes.is_empty() {
            let mut svcs: Vec<String> = self.mach.clone();
            svcs.extend(self.mach_prefixes.iter().map(|p| format!("{p}*")));
            v.push(format!(
                "macOS mach-lookup granted by the app patch (add-only; clipboard/keychain/TCC/window-server stay denied): {}",
                svcs.join(" ")
            ));
        }
        v
    }

    /// Plain-text manifest of the effective boundary, written into the box at
    /// launch and exposed as `$BOXPI_BOUNDARY`. Processes inside can read the
    /// exact grants/masks instead of probing by trial-and-error writes.
    pub fn boundary_manifest(&self, home_label: &str, extra_notes: &[String]) -> String {
        fn paths(v: &[PathBuf]) -> String {
            if v.is_empty() {
                "none".to_string()
            } else {
                v.iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            }
        }
        let mut s = String::new();
        s.push_str("# boxpi boundary manifest (generated at launch; effective policy inside this box)\n");
        s.push_str(&format!(
            "profile={}\nkey={}\nhome={}\nnet={:?}\ndisplay={}\ndbus={:?}\naudio={:?}\nseccomp={:?}\nuserns={:?}\ncache={}\n",
            self.profile,
            self.key,
            home_label,
            self.net,
            self.display.label(),
            self.dbus,
            self.audio,
            self.seccomp,
            self.userns,
            self.cache.label()
        ));
        let mut rw = self.rw.clone();
        for p in &self.auto_rw {
            if !rw.contains(p) {
                rw.push(p.clone());
            }
        }
        s.push_str(&format!("rw (host-writable): {}\n", paths(&rw)));
        s.push_str(&format!("passthrough (host-writable bind): {}\n", paths(&self.passthrough)));
        s.push_str(&format!("ro (host-read-only view): {}\n", paths(&self.ro)));
        s.push_str(&format!("narrow (app-scoped unmask): {}\n", paths(&self.narrow)));
        s.push_str(&format!("shared_caches (host-writable): {}\n", paths(&self.shared_caches)));
        s.push_str(&format!("mask_read_dirs (hidden/EPERM): {}\n", paths(&self.mask_read_dirs)));
        s.push_str(&format!("mask_read_files (hidden/EPERM): {}\n", paths(&self.mask_read_files)));
        s.push_str(&format!("mask_exec_dirs (writes denied): {}\n", paths(&self.mask_exec_dirs)));
        s.push_str(&format!("mask_exec_files (writes denied): {}\n", paths(&self.mask_exec_files)));
        s.push_str(&format!("mask_exec_bins (writes denied): {}\n", paths(&self.mask_exec_bins)));
        if !self.mach.is_empty() || !self.mach_prefixes.is_empty() {
            let mut svcs = self.mach.clone();
            svcs.extend(self.mach_prefixes.iter().map(|p| format!("{p}*")));
            s.push_str(&format!("mach (macOS XPC allowlist): {}\n", svcs.join(" ")));
        }
        if !self.env_extra.is_empty() {
            let keys: Vec<&str> = self.env_extra.iter().map(|(k, _)| k.as_str()).collect();
            s.push_str(&format!("env_set: {}\n", keys.join(" ")));
        }
        s.push_str("notes:\n");
        for n in self.notes().iter().chain(extra_notes.iter()) {
            s.push_str(&format!("- {n}\n"));
        }
        s.push_str(
            "# Writes outside the rw/passthrough/shared_caches list are denied by policy\n\
             # (EPERM on macOS; EROFS or vanish into a tmp-overlay on Linux) -- that is\n\
             # expected, not a bug. Do not hammer denied paths or try to change the\n\
             # sandbox from inside; requested capabilities are host-side edits to the\n\
             # env/app file. Full red/green self-test (run on the HOST):\n\
             #   boxpi probe <env|profile>\n",
        );
        s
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
        // Root (`/`) and other paths without a final component still exist and
        // must reach the protected-path guard instead of silently vanishing.
        None => return canonical(&pat).into_iter().collect(),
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
        || [
            "/tmp",
            "/var/tmp",
            "/dev",
            "/proc",
            "/run",
            "/sys",
            // macOS: /tmp -> /private/tmp, and temp_dir() lives under /var/folders
            // (or /private/var/folders). Auto-granting a cwd there would expose a
            // shared temp root just like Linux /tmp.
            "/private/tmp",
            "/private/var/tmp",
            "/var/folders",
            "/private/var/folders",
        ]
        .iter()
        .any(|x| p.starts_with(x))
}

/// Explicit `rw`/`passthrough`/`ro` must not re-expose `/`, `$HOME` or an
/// ancestor of `$HOME`, nor a shared temp/system root (Linux /tmp, macOS
/// /private/tmp and /var/folders).
fn protected_grant(p: &Path, home: &Path) -> bool {
    if p == Path::new("/") || p == home || home.starts_with(p) {
        return true;
    }
    [
        "/tmp",
        "/var/tmp",
        "/dev",
        "/proc",
        "/run",
        "/sys",
        "/private/tmp",
        "/private/var/tmp",
        "/var/folders",
        "/private/var/folders",
    ]
    .iter()
    .map(Path::new)
    .any(|root| p == root || root.starts_with(p))
}

/// macOS `RLIMIT_NPROC` is a per-UID limit, not a per-sandbox one. The host
/// user already owns hundreds of processes, so the requested `tasks_max` is a
/// budget *above* that baseline (clamped below the current hard limit).
#[cfg(target_os = "macos")]
pub fn macos_user_process_count() -> u64 {
    let uid = unsafe { libc::getuid() };
    std::process::Command::new("ps")
        .args(["-u", &uid.to_string(), "-o", "pid="])
        .output()
        .ok()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count() as u64
        })
        .unwrap_or(1)
}

#[cfg(target_os = "macos")]
pub fn macos_nproc_limit(spec: &Spec) -> u64 {
    if spec.tasks_max == 0 {
        return 0;
    }
    let base = macos_user_process_count();
    let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    let hard = unsafe {
        if libc::getrlimit(libc::RLIMIT_NPROC, &mut rl) == 0 {
            rl.rlim_max
        } else {
            u64::MAX
        }
    };
    let desired = base.saturating_add(spec.tasks_max);
    if hard == u64::MAX {
        desired
    } else {
        desired.min(hard)
    }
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

pub fn env_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Persist key for a named environment: profile + env name. For `agent` + `pi`
/// this is exactly the legacy `agent:pi` key, so existing state is reused.
pub fn env_key(profile: &str, name: &str) -> String {
    format!("{profile}:{name}")
}

pub fn env_path(name: &str) -> PathBuf {
    config_dir().join("envs").join(format!("{name}.toml"))
}

/// Parse an env file body (kept separate from IO so `cargo test` can assert the
/// schema without touching `~/.config`).
pub fn parse_env(name: &str, text: &str) -> Result<EnvFile, String> {
    let env: EnvFile = toml::from_str(text).map_err(|e| format!("envs/{name}.toml: {e}"))?;
    if env.profile.trim().is_empty() {
        return Err(format!(
            "envs/{name}.toml: `profile` must name the security posture for this environment"
        ));
    }
    Ok(env)
}

/// Look up `envs/<name>.toml`. Invalid names are an error; a missing file is
/// `Ok(None)` so callers can fall back (e.g. `probe <profile>`).
pub fn load_env(name: &str) -> Result<Option<EnvFile>, String> {
    if !env_name_ok(name) {
        return Err(format!(
            "invalid environment name `{name}` (allowed: ASCII letters/digits, `-`, `_`, `.`, max 64 chars)"
        ));
    }
    let p = env_path(name);
    if !p.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    parse_env(name, &text).map(Some)
}

/// Write `envs/<name>.toml` atomically (mode 0600) with a header explaining the
/// additive-only semantics. Writing data files only; never launches anything.
pub fn write_env(name: &str, env: &EnvFile) -> Result<PathBuf, String> {
    if !env_name_ok(name) {
        return Err(format!(
            "invalid environment name `{name}` (allowed: ASCII letters/digits, `-`, `_`, `.`, max 64 chars)"
        ));
    }
    let path = env_path(name);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let body = toml::to_string(env).map_err(|e| format!("envs/{name}.toml: {e}"))?;
    let text = format!(
        "# boxpi environment `{name}` (written by `boxpi create`).\n\
         # Additive grants on profile `{}` only; hard secrets / keychain / TCC can never be unmasked.\n\
         # Every command in `boxpi enter {name}` shares persist key `{}` (one instance at a time).\n\
         # `enter` never auto-grants the current directory: list workspace dirs here, e.g. rw = [\"~/projects\"].\n\
         # Review edits with `boxpi probe {name}`.\n\
         {}",
        env.profile,
        env_key(&env.profile, name),
        body
    );
    let tmp = path.with_extension(format!("toml.tmp-{}", std::process::id()));
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(text.as_bytes())
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {e}", path.display())
    })?;
    Ok(path)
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
    let pty = profile.pty || app.map(|a| a.pty).unwrap_or(false);

    // ---- masks ------------------------------------------------------------
    let mut read_pats: BTreeSet<&str> = DEFAULT_MASK_READ.iter().copied().collect();
    #[cfg(target_os = "macos")]
    read_pats.extend(DEFAULT_MASK_READ_MACOS.iter().copied());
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
    #[allow(unused_mut)]
    let mut exec_dir_pats: Vec<&str> = DEFAULT_MASK_EXEC_DIRS.to_vec();
    #[cfg(target_os = "macos")]
    exec_dir_pats.extend(DEFAULT_MASK_EXEC_DIRS_MACOS.iter().copied());
    for pat in exec_dir_pats {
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
    let mut auto_rw: Vec<PathBuf> = Vec::new();
    for p in profile
        .rw
        .iter()
        .chain(app.map(|a| a.rw.iter()).into_iter().flatten())
        .chain(ov.rw.iter())
    {
        let raw = tilde_expand(p);
        if protected_grant(&raw, &host_home) {
            return Err(format!(
                "rw cannot grant $HOME, /, an ancestor of $HOME, or a shared temp/system root ({}); grant a concrete child directory instead",
                raw.display()
            ));
        }
        for x in expand(p) {
            if protected_grant(&x, &host_home) {
                return Err(format!(
                    "rw cannot grant $HOME, /, an ancestor of $HOME, or a shared temp/system root ({}); grant a concrete child directory instead",
                    x.display()
                ));
            }
            rw.insert(x);
        }
    }
    let auto_cwd = ov.cwd_rw
        || (matches!(profile_name, "agent" | "agent-gui") && !ov.no_cwd_rw);
    if auto_cwd {
        if risky_rw(&cwd, &host_home) {
            eprintln!(
                "boxpi: not taking rw from {} automatically (that would re-expose /tmp, /run or all of $HOME)",
                cwd.display()
            );
        } else if rw.insert(cwd.clone()) {
            auto_rw.push(cwd.clone());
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
            // Masked roots that are hard-secret trees (including symlinked
            // `~/.ssh` targets) remain off-limits even if the narrow path names
            // the symlink target directly.
            let mut hard_mask_dirs: Vec<PathBuf> = Vec::new();
            for pat in profile
                .mask_read
                .iter()
                .chain(a.mask_read.iter())
            {
                if hard_secret(&tilde_expand(pat)) {
                    hard_mask_dirs.extend(expand(pat).into_iter().filter(|x| x.is_dir()));
                }
            }
            for pat in &a.narrow {
                let targets = expand(pat);
                if targets.is_empty() {
                    return Err(format!(
                        "app `{key}`: narrow target {pat} does not exist (cannot unmask a missing path)"
                    ));
                }
                for p in targets {
                    if !p.is_file() {
                        return Err(format!(
                            "refusing narrow {}: narrow must name a concrete regular file, not a directory or special file",
                            p.display()
                        ));
                    }
                    let real = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                    if hard_secret(&tilde_expand(pat))
                        || hard_secret(&p)
                        || hard_secret(&real)
                        || hard_mask_dirs.iter().any(|d| p.starts_with(d) || real.starts_with(d))
                    {
                        return Err(format!(
                            "refusing narrow {}: private keys / keychains / credential stores are never unmaskable (hard blacklist)",
                            p.display()
                        ));
                    }
                    // Exec-surface dirs stay off-limits. A file listed as an
                    // exec-surface file may only be narrowed when it is also a
                    // direct secret-read mask (e.g. ~/.npmrc): narrowing removes
                    // the blanking rule, while the exec mask still binds it
                    // host-read-only (never writable, never a write channel).
                    let also_read_masked = mask_read_files.contains(&p);
                    if (mask_exec_files.contains(&p) && !also_read_masked)
                        || mask_exec_dirs.iter().any(|d| p == *d || p.starts_with(d))
                    {
                        return Err(format!(
                            "refusing narrow {}: only secret-read masks can be undone; the exec surface stays read-only",
                            p.display()
                        ));
                    }
                    let before = mask_read_dirs.len() + mask_read_files.len();
                    mask_read_dirs.retain(|x| x != &p);
                    mask_read_files.retain(|x| x != &p);
                    let removed = mask_read_dirs.len() + mask_read_files.len() < before;
                    let parent_masked = mask_read_dirs.iter().any(|d| d != &p && p.starts_with(d));
                    if !removed && !parent_masked {
                        return Err(format!(
                            "refusing narrow {}: path is not masked by the policy (nothing to unmask)",
                            p.display()
                        ));
                    }
                    if parent_masked {
                        narrow_rebind.push(p.clone());
                    }
                    narrow.push(p);
                }
            }
        }
    }

    // ---- mach: app-scoped XPC (locked to exact names, hard blacklist) -------
    let mut mach: Vec<String> = Vec::new();
    let mut mach_prefixes: Vec<String> = Vec::new();
    if let Some(a) = app {
        for name in &a.mach {
            let n = name.trim();
            if !valid_mach_name(n) {
                return Err(format!(
                    "app `{key}`: invalid mach service name `{name}` (allowed: [A-Za-z0-9._@-], max 128 chars; no spaces or wildcards)"
                ));
            }
            if hard_deny_mach(n) {
                return Err(format!(
                    "refusing mach {n}: clipboard / keychain / TCC / window-server services are never grantable by an app patch (hard blacklist; display is a profile axis)"
                ));
            }
            if !mach.iter().any(|x| x == n) {
                mach.push(n.to_string());
            }
        }
        for pfx in &a.mach_prefixes {
            let p = pfx.trim();
            if !p.ends_with('.') || !valid_mach_name(p) {
                return Err(format!(
                    "app `{key}`: invalid mach prefix `{pfx}` (must end with `.` and use [A-Za-z0-9._@-])"
                ));
            }
            if hard_deny_mach(p) || HARD_DENY_MACH.iter().any(|d| d.starts_with(p)) {
                return Err(format!(
                    "refusing mach prefix {p}: it would cover a hard-denied service (clipboard / keychain / TCC / window server)"
                ));
            }
            if !mach_prefixes.iter().any(|x| x == p) {
                mach_prefixes.push(p.to_string());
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
        let raw = tilde_expand(p);
        if protected_grant(&raw, &host_home) {
            return Err(format!(
                "passthrough cannot be $HOME, an ancestor of it, or a shared temp/system root ({}): that disables the overlay",
                raw.display()
            ));
        }
        for x in expand(p) {
            if protected_grant(&x, &host_home) {
                return Err(format!(
                    "passthrough cannot be $HOME, an ancestor of it, or a shared temp/system root ({}): that disables the overlay",
                    x.display()
                ));
            }
            passthrough.push(x);
        }
    }
    passthrough.sort();
    passthrough.dedup();

    // ---- ro: read-only host views (private-HOME symlink / tmp-overlay) -----
    let mut ro: Vec<PathBuf> = Vec::new();
    for p in app
        .map(|a| a.ro.iter())
        .into_iter()
        .flatten()
        .chain(ov.ro.iter())
    {
        let raw = tilde_expand(p);
        if protected_grant(&raw, &host_home) {
            return Err(format!(
                "ro cannot be $HOME, an ancestor of it, or a shared temp/system root ({}): that hides the sandbox HOME",
                raw.display()
            ));
        }
        for x in expand(p) {
            if protected_grant(&x, &host_home) {
                return Err(format!(
                    "ro cannot be $HOME, an ancestor of it, or a shared temp/system root ({}): that hides the sandbox HOME",
                    x.display()
                ));
            }
            ro.push(x);
        }
    }
    ro.sort();
    ro.dedup();

    // ---- extra env from the app file (literals, never inherited) ----------
    // Exact same path in `ro` and a writable grant is contradictory. Nested
    // paths are ordered by depth in the backends: the more specific grant wins
    // (`ro ~/.pi` + `rw ~/.pi/agent/sessions`, or `rw ~/.pi/agent` +
    // `ro ~/.pi/agent/extensions`).
    for w in passthrough.iter().chain(rw.iter()) {
        for r in &ro {
            if r == w {
                return Err(format!(
                    "policy conflict: {} is both ro and writable; drop one of the two",
                    r.display()
                ));
            }
        }
    }

    // ---- shared package caches (profile cache = "shared") ------------------
    let mut shared_caches: Vec<PathBuf> = Vec::new();
    if profile.cache == CacheMode::Shared {
        for pat in SHARED_CACHE_DIRS {
            for p in expand(pat) {
                if p.is_dir() {
                    shared_caches.push(p);
                }
            }
        }
        shared_caches.sort();
        shared_caches.dedup();
        for w in &shared_caches {
            for r in &ro {
                if r == w {
                    return Err(format!(
                        "policy conflict: {} is both ro and a shared cache; drop one of the two",
                        r.display()
                    ));
                }
            }
        }
    }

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
    let (mut mem_max, mut tmpfs_size, mut fsize, mut tasks_max, mut cpu_quota, mut cpu_time, mut nofile) = (
        parse_size(ov.mem.as_deref().unwrap_or(&profile.mem_max))?,
        parse_size(&profile.tmpfs_size)?,
        parse_size(&profile.fsize)?,
        ov.tasks.unwrap_or(profile.tasks_max),
        ov.cpu.unwrap_or(profile.cpu_quota),
        ov.cpu_time.unwrap_or(profile.cpu_time),
        profile.nofile,
    );
    if ov.no_limits {
        mem_max = 0;
        tmpfs_size = 0;
        fsize = 0;
        tasks_max = 0;
        cpu_quota = 0;
        cpu_time = 0;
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
        cache: profile.cache,
        userns,
        devices,
        mask_read_dirs,
        mask_read_files,
        mask_exec_dirs,
        mask_exec_files,
        mask_exec_bins,
        passthrough,
        ro,
        shared_caches,
        narrow,
        narrow_rebind,
        mach,
        mach_prefixes,
        pty,
        env_extra,
        rw: rw.into_iter().collect(),
        auto_rw,
        host_home,
        uid,
        mem_max,
        tasks_max,
        cpu_quota,
        cpu_time,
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
        assert!(hard_secret(Path::new("/home/x/.ssh/config")));
        assert!(hard_secret(Path::new("/home/x/.config/gh/hosts.yml")));
        assert!(hard_secret(Path::new("/Users/x/Library/Application Support/Firefox/profiles.ini")));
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

        // directory -> refused even with a reason
        let dir = d.join("secretdir");
        std::fs::create_dir_all(&dir).unwrap();
        let mut pdir = base_profile();
        pdir.mask_read = vec![dir.display().to_string()];
        let dir_app = AppOverride {
            reason: "test".into(),
            narrow: vec![dir.display().to_string()],
            ..Default::default()
        };
        assert!(resolve("agent", &pdir, Some(&dir_app), "k", vec!["/bin/true".into()], d.clone(), &ov).is_err());

        // a file inside a hard-secret tree (even a benign leaf) -> refused
        let ssh = d.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        let ssh_cfg = ssh.join("config");
        std::fs::write(&ssh_cfg, "x").unwrap();
        let mut pssh = base_profile();
        pssh.mask_read = vec![ssh.display().to_string(), ssh_cfg.display().to_string()];
        let ssh_app = AppOverride {
            reason: "test".into(),
            narrow: vec![ssh_cfg.display().to_string()],
            ..Default::default()
        };
        assert!(resolve("agent", &pssh, Some(&ssh_app), "k", vec!["/bin/true".into()], d.clone(), &ov).is_err());

        // symlinked secret directory: naming the resolved target directly is
        // still refused because the profile masked it as ~/.ssh
        let real_ssh = d.join("real-ssh-target");
        std::fs::create_dir_all(&real_ssh).unwrap();
        let real_cfg = real_ssh.join("config");
        std::fs::write(&real_cfg, "x").unwrap();
        let ssh_link = d.join("ssh-link/.ssh");
        std::fs::create_dir_all(ssh_link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real_ssh, &ssh_link).unwrap();
        let mut plink = base_profile();
        plink.mask_read = vec![ssh_link.display().to_string()];
        let link_app = AppOverride {
            reason: "test".into(),
            narrow: vec![real_cfg.display().to_string()],
            ..Default::default()
        };
        assert!(resolve("agent", &plink, Some(&link_app), "k", vec!["/bin/true".into()], d.clone(), &ov).is_err());

        // a file that is not masked at all -> refused (nothing to unmask)
        let loose_dir = scratch("narrow-loose");
        let loose = loose_dir.join("loose.txt");
        std::fs::write(&loose, "x").unwrap();
        let loose_app = AppOverride {
            reason: "test".into(),
            narrow: vec![loose.display().to_string()],
            ..Default::default()
        };
        assert!(resolve("agent", &p, Some(&loose_app), "k", vec!["/bin/true".into()], d.clone(), &ov).is_err());

        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&loose_dir);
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
    fn rw_rejects_home_root_and_shared_temp() {
        let p = base_profile();
        let cmd = vec!["/bin/true".into()];
        for bad in ["~", "/", "/tmp", "/var/tmp", "/run"] {
            let ov = Overrides {
                rw: vec![bad.into()],
                ..Default::default()
            };
            let r = resolve("agent", &p, None, "k", cmd.clone(), home_dir(), &ov);
            assert!(r.is_err(), "rw {bad} should be rejected: {r:?}");
        }
        // A concrete child directory is fine.
        let d = scratch("rw-child");
        let ov = Overrides {
            rw: vec![d.display().to_string()],
            ..Default::default()
        };
        let spec = resolve("untrusted", &p, None, "k", cmd, d.clone(), &ov).unwrap();
        assert!(spec.rw.contains(&d));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn agent_profiles_mark_auto_cwd_rw() {
        let cmd = vec!["/bin/true".into()];
        let cwd = std::env::current_dir().unwrap();
        for name in ["agent", "agent-gui"] {
            let (_, text) = BUILTIN_PROFILES.iter().find(|(n, _)| *n == name).unwrap();
            let p: Profile = toml::from_str(text).unwrap();
            let spec = resolve(name, &p, None, "k", cmd.clone(), cwd.clone(), &Overrides::default()).unwrap();
            assert_eq!(spec.auto_rw, vec![cwd.clone()]);
            assert!(spec.rw.contains(&cwd));
        }
        let (_, text) = BUILTIN_PROFILES.iter().find(|(n, _)| *n == "untrusted").unwrap();
        let p: Profile = toml::from_str(text).unwrap();
        let spec = resolve("untrusted", &p, None, "k", cmd, cwd, &Overrides::default()).unwrap();
        assert!(spec.auto_rw.is_empty());
    }

    #[test]
    fn env_enter_disables_auto_cwd() {
        let d = scratch("env-cwd");
        let p = base_profile();
        let cmd = vec!["/bin/true".into()];
        let cwd = std::env::current_dir().unwrap();
        let env = EnvFile { profile: "agent".into(), ..Default::default() };
        let ov = Overrides { no_cwd_rw: true, ..Default::default() };
        let spec = resolve(
            "agent",
            &p,
            Some(&env.grants()),
            "agent:hello",
            cmd.clone(),
            cwd.clone(),
            &ov,
        )
        .unwrap();
        assert!(spec.rw.is_empty(), "env enter must not auto-grant cwd: {:?}", spec.rw);
        assert!(spec.auto_rw.is_empty());

        // Explicit --rw is still an additive grant.
        let ov = Overrides {
            no_cwd_rw: true,
            rw: vec![d.display().to_string()],
            ..Default::default()
        };
        let spec = resolve("agent", &p, Some(&env.grants()), "agent:hello", cmd.clone(), cwd.clone(), &ov).unwrap();
        assert!(spec.rw.contains(&d));
        assert!(spec.auto_rw.is_empty());

        // --cwd-rw opts in explicitly.
        let ov = Overrides { cwd_rw: true, ..Default::default() };
        let spec = resolve("agent", &p, Some(&env.grants()), "agent:hello", cmd, cwd.clone(), &ov).unwrap();
        assert!(spec.auto_rw == vec![cwd.clone()]);
    }

    #[test]
    fn narrow_rebinds_even_when_also_explicitly_masked() {
        let d = scratch("narrow-parent");
        let pi = d.join("pi");
        let auth = pi.join("agent/auth.json");
        std::fs::create_dir_all(auth.parent().unwrap()).unwrap();
        std::fs::write(&auth, "x").unwrap();

        let mut p = base_profile();
        p.mask_read = vec![pi.display().to_string(), auth.display().to_string()];
        let app = AppOverride {
            reason: "test".into(),
            narrow: vec![auth.display().to_string()],
            ..Default::default()
        };
        let ov = Overrides::default();
        let spec = resolve("agent", &p, Some(&app), "k", vec!["/bin/true".into()], d.clone(), &ov).unwrap();
        assert!(spec.mask_read_dirs.contains(&pi));
        assert!(!spec.mask_read_files.contains(&auth));
        assert_eq!(spec.narrow_rebind, vec![auth.clone()]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ro_nested_grants_resolve_and_equal_conflicts_fail() {
        let d = scratch("ro-nested");
        let pi = d.join(".pi");
        let sessions = pi.join("agent/sessions");
        std::fs::create_dir_all(&sessions).unwrap();
        let p = base_profile();
        let ov = Overrides::default();
        let cmd = vec!["/bin/true".into()];

        // ro parent + rw child and rw parent + ro child are ordered by depth.
        let app = AppOverride {
            ro: vec![pi.display().to_string()],
            rw: vec![sessions.display().to_string()],
            ..Default::default()
        };
        let spec = resolve("agent", &p, Some(&app), "k", cmd.clone(), d.clone(), &ov).unwrap();
        assert!(spec.ro.contains(&pi));
        assert!(spec.rw.contains(&sessions));

        let app = AppOverride {
            rw: vec![pi.display().to_string()],
            ro: vec![sessions.display().to_string()],
            ..Default::default()
        };
        assert!(resolve("agent", &p, Some(&app), "k", cmd.clone(), d.clone(), &ov).is_ok());

        // The exact same path cannot be both ro and rw.
        let app = AppOverride {
            ro: vec![pi.display().to_string()],
            rw: vec![pi.display().to_string()],
            ..Default::default()
        };
        assert!(resolve("agent", &p, Some(&app), "k", cmd, d.clone(), &ov).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn mach_grants_accept_exact_names_and_refuse_hard_denied() {
        let d = scratch("mach");
        let p = base_profile();
        let ov = Overrides::default();
        let cmd = vec!["/bin/true".into()];
        let app = AppOverride {
            mach: vec![
                "com.apple.CoreSimulator.CoreSimulatorService".into(),
                "com.apple.usbmuxd".into(),
            ],
            mach_prefixes: vec!["com.apple.dt.".into()],
            ..Default::default()
        };
        let spec = resolve("agent", &p, Some(&app), "k", cmd.clone(), d.clone(), &ov).unwrap();
        assert_eq!(spec.mach.len(), 2);
        assert_eq!(spec.mach_prefixes, vec!["com.apple.dt.".to_string()]);

        // Clipboard / keychain / TCC / window server are never grantable.
        for bad in [
            "com.apple.pasteboard.1",
            "com.apple.securityd",
            "com.apple.securityd.xpc",
            "com.apple.windowserver.active",
        ] {
            let app = AppOverride { mach: vec![bad.into()], ..Default::default() };
            let e = resolve("agent", &p, Some(&app), "k", cmd.clone(), d.clone(), &ov).unwrap_err();
            assert!(e.contains("hard blacklist"), "{bad}: {e}");
        }
        // A prefix that would cover a hard-denied service is refused.
        for bad in ["com.apple.", "com.apple.securityd.", "com.apple.TCC."] {
            let app = AppOverride { mach_prefixes: vec![bad.into()], ..Default::default() };
            let e = resolve("agent", &p, Some(&app), "k", cmd.clone(), d.clone(), &ov).unwrap_err();
            assert!(e.contains("hard-denied"), "{bad}: {e}");
        }
        // Injection / malformed names fail closed.
        for bad in ["com.apple.foo\" (allow file-write*)", "", "com.apple.foo bar", "*", ".."] {
            let app = AppOverride { mach: vec![bad.into()], ..Default::default() };
            assert!(
                resolve("agent", &p, Some(&app), "k", cmd.clone(), d.clone(), &ov).is_err(),
                "{bad:?} must be rejected"
            );
        }
        // Prefixes must end with a dot.
        let app = AppOverride { mach_prefixes: vec!["com.apple.dt".into()], ..Default::default() };
        assert!(resolve("agent", &p, Some(&app), "k", cmd.clone(), d.clone(), &ov).is_err());
        let _ = std::fs::remove_dir_all(&d);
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
        let (_, agent) = BUILTIN_PROFILES.iter().find(|(n, _)| *n == "agent").unwrap();
        let a: Profile = toml::from_str(agent).unwrap();
        assert_eq!(a.cache, CacheMode::Shared);
        let (_, untrusted) = BUILTIN_PROFILES.iter().find(|(n, _)| *n == "untrusted").unwrap();
        let u: Profile = toml::from_str(untrusted).unwrap();
        assert_eq!(u.cache, CacheMode::Private);
        assert_eq!(u.cpu_time, 600);
        assert_eq!(u.nofile, 1024);
        let (_, agent_gui) = BUILTIN_PROFILES.iter().find(|(n, _)| *n == "agent-gui").unwrap();
        let _: Profile = toml::from_str(agent_gui).unwrap();
        let no_cache = "home = \"ro\"\ndisplay = \"none\"\ndbus = \"none\"\naudio = \"none\"\ninput = \"none\"\nnet = \"host\"\nseccomp = \"std\"\n";
        assert_eq!(toml::from_str::<Profile>(no_cache).unwrap().cache, CacheMode::Private);
        let bad_cache = format!("{no_cache}cache = \"sometimes\"\n");
        assert!(toml::from_str::<Profile>(&bad_cache).is_err());
    }

    #[test]
    fn unknown_key_fails_closed() {
        let bad = "home = \"ro\"\ndisplay = \"none\"\ndbus = \"none\"\naudio = \"none\"\ninput = \"none\"\nnet = \"host\"\nseccomp = \"std\"\nallow_ssh = true\n";
        assert!(toml::from_str::<Profile>(bad).is_err());
    }

    #[test]
    fn pty_is_additive_and_defaults_off() {
        let off = parse_env("p", "profile = \"agent\"").unwrap();
        assert!(!off.pty);
        assert!(!off.grants().pty);
        let on = parse_env("p", "profile = \"agent\"\npty = true").unwrap();
        assert!(on.pty);
        assert!(on.grants().pty);
        let app: AppOverride = toml::from_str("pty = true").unwrap();
        assert!(app.pty);
        let round = EnvFile::from_app("agent", &app);
        assert!(round.pty);
        // false is omitted from serialized env files; true round-trips.
        let s = toml::to_string(&off).unwrap();
        assert!(!s.contains("pty"));
        let s = toml::to_string(&on).unwrap();
        assert!(s.contains("pty = true"));
        // resolve folds app/env opt-in into the spec
        let d = scratch("pty-resolve");
        let p = base_profile();
        let ov = Overrides::default();
        let cmd = vec!["/bin/true".into()];
        let spec = resolve("agent", &p, Some(&on.grants()), "k", cmd.clone(), d.clone(), &ov).unwrap();
        assert!(spec.pty);
        let spec = resolve("agent", &p, None, "k", cmd, d.clone(), &ov).unwrap();
        assert!(!spec.pty);
    }

    #[test]
    fn env_names_and_keys() {
        for ok in ["pi", "agent.work-1", "hello_world", "A"] {
            assert!(env_name_ok(ok), "{ok} should be a valid env name");
        }
        let long = "a".repeat(65);
        for bad in ["", ".", "..", "a/b", "../x", "x:y", "with space", long.as_str()] {
            assert!(!env_name_ok(bad), "{bad:?} should be rejected");
        }
        // `agent` + `pi` keeps the legacy persist key (existing state is reused).
        assert_eq!(env_key("agent", "pi"), "agent:pi");
    }

    #[test]
    fn env_file_schema_is_additive_and_strict() {
        let text = r#"
profile = "agent"
ro = ["~/.config/boxpi-agent/ssh"]
narrow = ["~/.pi/agent/auth.json"]
reason = "pi credentials are self-access"
note = "agent workspace"

[env]
GIT_SSH_COMMAND = "ssh -i $HOME/key"
"#;
        let env = parse_env("pi", text).unwrap();
        assert_eq!(env.profile, "agent");
        let g = env.grants();
        assert_eq!(g.profile, "agent");
        assert_eq!(g.ro, vec!["~/.config/boxpi-agent/ssh"]);
        assert_eq!(g.narrow, vec!["~/.pi/agent/auth.json"]);
        assert_eq!(g.reason, "pi credentials are self-access");
        assert_eq!(g.env.get("GIT_SSH_COMMAND").map(|s| s.as_str()), Some("ssh -i $HOME/key"));

        // Missing / empty profile, unknown keys and malformed TOML fail closed.
        assert!(parse_env("x", "rw = [\"~/x\"]").is_err());
        assert!(parse_env("x", "profile = \"   \"").is_err());
        assert!(parse_env("x", "profile = \"agent\"\nbogus = 1").is_err());
        assert!(parse_env("x", "profile = [").is_err());

        // Serialization skips empty fields and keeps `[env]` as a trailing table.
        let env = EnvFile {
            profile: "agent".into(),
            rw: vec!["~/x".into()],
            env: [("K".to_string(), "V".to_string())].into_iter().collect(),
            ..Default::default()
        };
        let out = toml::to_string(&env).unwrap();
        assert!(out.contains("profile = \"agent\""));
        assert!(out.contains("rw = [\"~/x\"]"));
        assert!(out.contains("[env]"));
        assert!(!out.contains("passthrough"));
        assert!(!out.contains("narrow"));
        let round: EnvFile = toml::from_str(&out).unwrap();
        assert_eq!(round.env.get("K").map(|s| s.as_str()), Some("V"));
    }
}
