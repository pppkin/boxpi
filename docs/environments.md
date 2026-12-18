# Environments and usage

boxpi gives each workflow a home: a named environment that bundles a security
posture with the paths and capabilities its tools need, and persists across
sessions. This document covers the environment model, configuration schema,
practical recipes, resource limits and platform notes. The security boundary
itself — threat model, mask tables, accepted gaps — is
[boundary.md](boundary.md).

## Three layers

| Layer | File | Role |
|---|---|---|
| Profile | built-in or `profiles/<name>.toml` | posture: home model, display, devices, network, limits |
| Environment | `envs/<name>.toml` | long-lived workspace: required `profile` + additive grants; persist key `<profile>:<name>` |
| App patch | `apps/<program>.toml` | optional per-program patch applied by `boxpi run` |

`boxpi enter <name>` compiles the environment once and executes your shell (or
a command) inside the resulting sandbox. The default is a login shell
(`$SHELL -l`) so your aliases and prompt keep working; pass `--no-rc` for a
clean shell (`zsh -f`, `bash --norc`, `fish --no-config`) without host rc files.
Every child process inherits the same HOME, grants and environment. The environment holds a per-key flock lease while
the shell is open; a second entry into the same environment fails with a clear
message. Use tmux outside boxpi for multiple shells.

An environment is deliberately not tied to one project directory. `enter`
never auto-grants the current directory (`cwd`); list workspaces explicitly
(`rw = ["~/projects"]`), pass `--rw PATH` / `--ro PATH`, or opt into a one-off
auto grant with `--cwd-rw`.

If `<profile>:<name>` matches a legacy `agent:<program>` key (for example
`agent:pi`), the existing state is reused. `boxpi du` lists every key's size
and `boxpi forget <key>` removes one.

## Recipes

### Development environment

Create a policy for your workspace, add only the tool state you use, then
verify and enter:

```bash
boxpi create agent --name dev --rw '~/projects'
boxpi probe dev
boxpi enter dev
```

A minimal file for a pi + MCP workspace:

```toml
# ~/.config/boxpi/envs/dev.toml
profile = "agent"
rw = ["~/projects", "~/.pi/agent", "~/.local/share/opencode-console"]
ro = ["~/.pi", "~/.config/mcpgw", "~/.config/iosbuild", "~/.agents"]
narrow = ["~/.pi/agent/auth.json"]
reason = "pi's own credentials are self-access inside this environment"
```

For a macOS iOS/Cloudflare toolchain, add the shared host state and the macOS
services it needs (use `--from-app pi` to copy an existing patch, then edit):

```toml
rw = [
  "~/Library/Preferences/.wrangler",
  "~/Library/Developer/Xcode",
  "~/Library/Developer/CoreDevice",
  "~/Library/Developer/CoreSimulator",
  "~/Library/Caches/com.apple.dt.Xcode",
  "~/Library/Caches/org.swift.swiftpm",
  "~/Library/org.swift.swiftpm",
  "~/Library/Developer/DVTDownloads",
  "~/.swiftpm",
]
mach = [
  "com.apple.CoreDevice.CoreDeviceService",
  "com.apple.CoreServices.coreservicesd",
  "com.apple.DiskArbitration.diskarbitrationd",
  "com.apple.FSEvents",
  "com.apple.bsd.dirhelper",
  "com.apple.distributed_notifications@Uv3",
  "com.apple.lsd.mapdb",
  "com.apple.lsd.modifydb",
  "com.apple.system.notification_center",
  "com.apple.system.opendirectoryd.membership",
  "com.apple.logd.events",
  "com.apple.CoreSimulator.CoreSimulatorService",
  "com.apple.CoreSimulator.simdiskimaged",
  "com.apple.CoreSimulator.SimLaunchHost-arm64",
  "com.apple.FileCoordination",
  "com.apple.mobileassetd.v2",
]
```

Migrating an existing patch:

```bash
boxpi create agent --name pi --from-app pi --rw '~/projects'
boxpi enter pi
```

`create --from-app` copies the additive grants and fails if the app patch was
reviewed against a different profile. Once entered, `apps/*.toml` patches do
not layer on top of the environment; the environment file is the reviewable
policy.

#### Tool notes

- **cf CLI on macOS** stores its encryption key in the macOS Keychain, which
  boxpi hard-denies (`securityd` is never grantable). Authenticate once inside
  the environment with the plaintext file fallback: `cf auth login
  --no-use-keyring --no-browser` (device flow prints a URL to open on the
  host). The credential store then lives in that environment's private HOME
  (`~/Library/Preferences/cloudflare`, mode 0600).
- **wrangler** keeps its host state in `~/Library/Preferences/.wrangler` on
  macOS; grant it `rw` to share login and token refresh.
- **mcpgw / iosbuild** are client-side loopback tools: grant their config
  directories `ro` (`~/.config/mcpgw`, `~/.config/iosbuild`) and `net = "host"`
  is already the default for `agent`.
- **Dedicated git push key**: see [Dedicated git push key](#dedicated-git-push-key) below; never grant `~/.ssh`.
- **Alternative keychains / credentials**: `narrow` can unmask a concrete,
  non-identity file (for example pi's `auth.json`), never a directory, never
  `~/.ssh`, keychains or browser stores.

### Dedicated git push key

Never grant `~/.ssh`, `~/.gitconfig` or `SSH_AUTH_SOCK`. Use a per-repo deploy
key in its own directory, mounted read-only into the environment:

```bash
install -d -m 700 ~/.config/boxpi-agent/ssh
ssh-keygen -t ed25519 -N '' -C 'boxpi deploy key' \
  -f ~/.config/boxpi-agent/ssh/deploy_key
chmod 600 ~/.config/boxpi-agent/ssh/deploy_key
cat ~/.config/boxpi-agent/ssh/deploy_key.pub
```

Add the public key to the target repository's **Settings → Deploy keys** and
check **Allow write access** (a repo-scoped deploy key, not an account key).
Grant the directory `ro` and route git through the key in the environment:

```toml
ro = ["~/.config/boxpi-agent/ssh"]
env = { GIT_SSH_COMMAND = 'ssh -i "$HOME/.config/boxpi-agent/ssh/deploy_key" -o IdentitiesOnly=yes -F /dev/null -o StrictHostKeyChecking=accept-new' }
```

`$HOME` expands inside the sandbox to the environment's private HOME, where
the read-only grant appears as a symlink. `-F /dev/null` ignores host SSH
config, `IdentitiesOnly=yes` offers only this key, and `accept-new` records the
host key in the environment's private `known_hosts`. Every `git` in the
environment uses the key automatically; the remote must be an SSH URL
(`git@github.com:OWNER/REPO.git`). Verify after entering with
`git ls-remote git@github.com:OWNER/REPO.git`.

Override per command with another key from the same read-only directory:

```bash
boxpi enter <env> -- \
  env GIT_SSH_COMMAND='ssh -i "$HOME/.config/boxpi-agent/ssh/other_key" -o IdentitiesOnly=yes -F /dev/null -o StrictHostKeyChecking=accept-new' \
  git ls-remote git@github.com:OWNER/REPO.git
```

The environment's `GIT_SSH_COMMAND` takes precedence over `core.sshCommand`;
to use `git -c` instead, unset it for that command:

```bash
boxpi enter <env> -- \
  env -u GIT_SSH_COMMAND git -c core.sshCommand='ssh -i "$HOME/.config/boxpi-agent/ssh/other_key" -o IdentitiesOnly=yes -F /dev/null -o StrictHostKeyChecking=accept-new' \
  ls-remote git@github.com:OWNER/REPO.git
```

### Game environment

```bash
boxpi create game --name play
boxpi enter play -- steam
# or a binary:
boxpi enter play -- ~/Games/SomeGame
```

The `game` profile already grants display (`wayland+x11`), full audio, GPU,
gamepad input and writable `~/Games`, `~/.steam`, `~/.local/share/Steam`,
`~/.wine`, `~/.config/unity3d`, `~/Documents/My Games`. Add extra paths when
needed:

```bash
boxpi create game --name play --rw '~/Games/Mods' --rw '~/Games/Saves'
boxpi enter play
```

On macOS the same posture maps to Seatbelt: IOKit/GPU Metal device access,
WindowServer/AppKit bootstrap for display profiles, and the platform's
rlimit/watchdog limits in place of systemd.

### Ad-hoc runs and learning

`boxpi run <profile> [options] -- <command...>` is for one-off runs. Its persist
key defaults to `<profile>:<program>` and its app patch defaults to
`apps/<program>.toml`; `agent`/`agent-gui` auto-add the current directory to
`rw` for this mode only (use `--ephemeral` for throwaway state).

```bash
boxpi run agent -- ./some-untrusted-binary
boxpi run game  -- steam
boxpi run agent-gui -- cargo run
boxpi learn agent -- ./some-app
```

`boxpi learn` runs the command once under the unchanged policy and prints
suggested `apps/<program>.toml` grants for human review (see below).

## Environment file schema

```toml
profile = "agent"          # required; selects the posture
rw = ["~/projects"]        # ordinary writable host grants
ro = ["~/.pi"]             # read-only host views
passthrough = []           # real writable host bind, mounted before masks
narrow = ["~/.pi/agent/auth.json"]
reason = "why the narrow target must be readable"
devices = ["gpu-render"]
mask_read = []             # additive masks only; cannot remove defaults
env = { GIT_SSH_COMMAND = "ssh -F /dev/null" }  # literal env vars
mach = []                  # macOS mach-lookup global names (allowlist)
mach_prefixes = []         # macOS prefixes ending in `.`
pty = true                 # add-only: allow PTY allocation + unix-socket outbound inside the box's private dirs (tmux & co)
note = "print this note at launch"
```

An environment is validated by the same `resolve()` path as an app patch:

- Unknown keys and malformed files are hard errors (`deny_unknown_fields`).
- `rw`/`ro`/`passthrough` reject `/`, `$HOME`, ancestors of `$HOME` and shared
  system/temp roots (`/tmp`, `/var/tmp`, `/var/folders`, `/dev`, `/proc`,
  `/run`, `/sys`, `/private/tmp`, `/private/var/tmp`, `/private/var/folders`).
- Nested `ro`/`rw` are ordered by path depth, so the more specific grant wins;
  the same path in both is refused. A path may not be both masked and `rw`.
- `narrow` names one existing, actually-masked regular file and requires
  `reason`. It cannot unmask identity/credential trees (`~/.ssh`, `~/.gnupg`,
  `~/.aws`, keychains, browser profiles, `id_*`, `*.pem`, `*.key`, …), nor a
  directory. It only removes a `mask_read` entry; the exec surface stays
  read-only.
- `mach`/`mach_prefixes` are additive; clipboard, `securityd`/Keychain, TCC and
  window-server services are a code-level hard blacklist and can never be
  granted by a file or CLI flag.
- `env` values are literals (never inherited). A value starting with `~/` is
  expanded to the host home; otherwise the value is passed verbatim. Variables
  such as `*_TOKEN`, `*_API_KEY`, `SSH_AUTH_SOCK` and the session bus are
  dropped by the host env allowlist.
- `pty` is off by default and only takes effect when declared: on macOS it
  grants `/dev/ptmx` and slave `/dev/ttysNNN` write/ioctl, points
  `TMUX_TMPDIR` at the box's private tmp, and allows unix-socket outbound
  inside the box's private HOME/TMPDIR/XDG_RUNTIME_DIR (host tmux/docker
  sockets stay denied). The tradeoff is that host `/dev/ttys*` devices of the
  same user share the path space; without it tmux fails with `Operation not
  permitted`.

### State, HOME and filesystem grants

```
~/.config/boxpi/envs/<name>.toml              environments
~/.config/boxpi/apps/<program>.toml           per-program patches
~/.config/boxpi/profiles/<name>.toml          whole-profile overrides
~/.local/state/boxpi/<key>/{upper,work,home}  state per persist key
~/.local/state/boxpi/log/<ts>-<key>.json      audit log (last 200 entries)
```

- **Linux**: `home = "overlay-persist"` writes into the per-key overlay upper
  under `~/.local/state/boxpi/<key>/upper`; host files stay untouched unless
  granted. `boxpi run` reports the count/top dirs of new files at exit;
  `--passthrough` (share a whole directory) or `narrow` (unmask one file) are
  explicit opt-outs.
- **macOS**: Seatbelt has no overlayfs, so `overlay-persist` maps to a private
  persistent HOME (`dir-persist`, under `.../<key>/home`), and writes to host
  paths fail with EPERM unless granted. Explicit `ro`/`rw`/`passthrough`/
  `narrow`/shared-cache host paths are symlinked into the private HOME at the
  same relative path (`$HOME/.pi -> /Users/x/.pi`). Pre-existing container-local
  entries are moved aside as `<name>.boxpi-local`, never deleted.
- **Secrets**: `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, keychains, browser
  profiles, agent auth files and similar defaults are masked (empty on Linux,
  EPERM on macOS). `narrow` can only undo a non-identity file mask; see
  [boundary.md](boundary.md) §6.6 for the complete table.
- **Shared package caches**: profiles with `cache = "shared"` expose existing
  package caches (`~/.cache/pip`, `~/.cache/uv`, `~/.cache/node-gyp`,
  `~/.npm/_cacache`, `~/.npm/_npx`, `~/.cargo/registry`, `~/.cargo/git`,
  `~/.bun/install/cache`, Homebrew/pnpm caches, …) as host-writable shared
  views; `mask_read` still wins over a shared cache. `agent` and `agent-gui`
  use `shared`; `game`, `browser`, `productivity` and `untrusted` stay private.
- **`passthrough` vs `ro`**: `passthrough` is a real writable host bind, useful
  for state that truly must be shared; prefer `ro` plus a narrow `rw`
  subdirectory unless both sides need concurrent writes without locking.
- **In-box boundary manifest**: every launch renders the effective policy
  (profile, rw/passthrough/ro/narrow/shared caches, masks, limits and notes)
  into a read-only file and exposes its path as `$BOXPI_BOUNDARY` inside the
  box (macOS `.../<key>/run/boxpi-boundary.txt`, Linux
  `/run/user/<uid>/boxpi-boundary.txt`). Processes inside should read it
  instead of probing with writes: denials (EPERM on macOS, EROFS/vanish on
  Linux) are policy, not breakage. `boxpi probe` must run on the host; invoked
  inside a box it refuses and points at the manifest.
- **`boxpi run` options**: `--name K` (persist key), `--app NAME` (patch),
  `--ephemeral` (fresh state), `--home`, `--net`, `--display`, `--userns`,
  `--mem`, `--tasks`, `--cpu`, `--cpu-time`, `--no-limits`, `--device`,
  `--rw`, `--passthrough`, `--ro`, `--rw-cwd`, `--dry-run`, `--no-log`,
  `--quiet`.

### Learning app patches

`boxpi learn <profile> [run options] -- <command...>` runs once under the
unchanged policy and prints a suggested `apps/<program>.toml` for review:

- **macOS**: Seatbelt denials are read from the unified log (`log stream`) and
  filtered to the payload's process group: home writes become `rw` suggestions
  (nearest existing dir), non-hard masked file reads become `narrow` candidates,
  concrete mach-lookup names become `mach` suggestions, and anything an app
  patch cannot express (network, backend gaps such as terminal `file-ioctl`) is
  listed separately. It also snapshots the private HOME before/after and flags
  new entries that shadow an existing host path.
- **Linux**: no deny log exists; learn reports overlay-upper writes from the
  existing upper diff.
- Learn only observes and prints; it never edits profiles or app files and
  never relaxes the sandbox.

## Resource limits

| Layer | Platform | Catches | Set by |
|---|---|---|---|
| `systemd-run --user --scope`: `MemoryMax`, `MemorySwapMax=0`, `TasksMax`, `CPUQuota` | Linux | memory, fork bombs, CPU | profile `mem_max`/`tasks_max`/`cpu_quota`; `--mem/--tasks/--cpu` |
| bwrap `--size` on `/tmp`, `/var/tmp` | Linux | temp dir growth | profile `tmpfs_size` |
| `RLIMIT_FSIZE`, `RLIMIT_CORE=0`, `RLIMIT_NOFILE`, `RLIMIT_CPU` | both | huge files, core dumps, fd exhaustion, per-process CPU | profile `fsize`/`nofile`/`cpu_time` |
| `RLIMIT_NPROC` (per-UID baseline + `tasks_max`) | macOS | fork/process explosion | profile `tasks_max` |
| sampled parent watchdog (500 ms) on RSS and private tmp / ephemeral HOME | macOS | memory and private-tmp growth | profile `mem_max`/`tmpfs_size` |

Defaults: `untrusted` 2G / 256 tasks / 512M tmp / 1G fsize plus
`cpu_time = 600`, `nofile = 1024`; `agent*`, `browser`, `productivity` use
12G / 2048 / 2G / 8G; `game` is unlimited. `MemorySwapMax=0` matters on hosts
with zram: a bare `MemoryMax` lets a large allocation spill into swap.
Termination depends on `systemd-oomd` (SIGTERM, 143) or the kernel OOM killer
(SIGKILL, 137).

## Requirements and platform notes

**Linux**: `bwrap` (bubblewrap), unprivileged user namespaces (kernel ≥ 6.10
recommended so nested userns can be disabled), optional `xdg-dbus-proxy` for
`dbus = "portals"` and `Xwayland` for `display = "wayland+x11"`.

**macOS**: built-in `/usr/bin/sandbox-exec` (Seatbelt) and `/usr/bin/env`.
macOS has no overlayfs, mount/pid/net namespaces, seccomp, Wayland/X11 or
systemd cgroups: `overlay-persist` maps to `dir-persist`; masked/exec-surface
writes fail with EPERM rather than vanishing; limits are rlimits plus the
sampled watchdog; `dbus = "portals"`, `cpu_quota`, userns and Wayland features
grant nothing (and print a note). GPU grants map to IOKit + Metal shader
compiler access (compute/offscreen rendering works without display); display
profiles map to WindowServer + LaunchServices/AppKit bootstrap while
pasteboard/securityd/TCC stay denied, and Screen Recording stays gated by TCC.
Firefox's inner sandbox is disabled via `MOZ_DISABLE_*` because Seatbelt
forbids nested sandbox-init (A16). Every mapping prints a launch note and is
covered by `boxpi probe`.

`boxpi doctor` marks each dependency ok / MISSING (and Linux-only capabilities
as INFO on macOS).

## Development

```bash
cargo build
cargo test                 # policy + backend profile shape (+ seccomp on Linux)
./target/debug/boxpi doctor
./target/debug/boxpi probe agent
```

```
src/policy.rs          profiles / environments / mask tables / resolution
src/backend/bwrap.rs   Spec -> argv (mount order = boundary.md I4)        [Linux]
src/backend/seatbelt.rs Spec -> SBPL profile + sandbox-exec argv          [macOS]
src/seccomp.rs         hand-written cBPF, no libseccomp dependency        [Linux]
src/portals.rs         xdg-dbus-proxy interface allowlist
src/probe.rs           boundary self-test (host half + in-box half)
src/learn.rs           deny-trace classifier + app-patch suggestions
src/state.rs           lease (flock) / du / forget / audit log
src/envs.rs            environment allowlist
src/doctor.rs          dependency and capability probe
```

## Status and gaps

The `seatbelt` backend is implemented (`sandbox-exec -p` SBPL). Complete
threat-model details, accepted gaps (A1–A16) and measured evidence live in
[boundary.md](boundary.md). In short: X11 exists only as nested Xwayland;
`audio = "full"` includes the microphone; 32-bit payloads are not covered by
the seccomp filter under `std` (killed under `strict`); there is no total disk
quota; on macOS `cpu_quota` is Linux-only; and `net = "host"` reaches host
localhost services (use `net = "none"` for untrusted programs).
