# boxpi

**A policy compiler, launcher and self-tester for bubblewrap (Linux) and
Seatbelt (macOS) sandboxes.**

One profile file in, one backend command line out — `bwrap` on Linux,
`sandbox-exec` on macOS — plus everything a shell script around them cannot do:
a compiled seccomp filter (Linux), launch-time discovery (wayland socket name,
controller nodes, dbus proxy socket), an overlay lease per app, and a probe
suite that re-proves the boundary on your machine.

English | [中文](README.zh.md)

## Background

Running a binary you downloaded, an AI agent, a game mod, or a build script means
handing it your SSH keys, your session bus, your clipboard and your dotfiles.
Containers solve that by demanding you package the program first. Hand-written
bwrap wrappers solve it for one program and then rot.

boxpi does not invent isolation: bubblewrap is the isolation on Linux, and
`sandbox-exec` / Seatbelt is the isolation on macOS. boxpi turns "which files
may this program read, which may it write, what may it talk to" into a
reviewable data file, and makes every claim in it testable.

The boundary itself — threat model, mask tables, accepted gaps — is
[docs/boundary.md](docs/boundary.md). Code implements it; when they disagree,
the document wins.

## Goals

- **The host filesystem is never written**, except through explicit `rw` grants.
- **Secrets are hidden or empty** inside the box, not inherited — on Linux a
  masked `~/.ssh` is a readable but empty directory; on macOS Seatbelt has no
  overlay, so reads are denied with EPERM instead (boundary.md §6.5).
- **Capabilities are enumerated**: no session bus, no container socket, no
  `sudo`, no `uinput`, no nested user namespaces unless the profile says so.
- **Fail closed**: unknown keys in config, unknown flags on the command line,
  and conflicting rules are hard errors, not warnings.
- **Prove it**: `boxpi probe` prints a red/green table instead of asking you to
  believe the summary.

## Philosophy

Three axes, three different defaults:

| Axis | Default | Reason |
|---|---|---|
| Read | open (`/` and `$HOME` readable) | reading the wrong file wastes time; it does not ruin a machine |
| Write | overlay upper or explicit `rw` only | "forbidden to write" is an infinite list, "allowed to write" is a finite one |
| IPC / devices | enumerated grants, everything else absent | lateral control (dbus, systemd, X11, podman) is the attack surface that matters |

So the command line can only **add** capability; it can never relax a mask.
There is no `--no-mask-ssh`. Unmasking means editing a profile file, which means
it shows up in a diff.

## What you get

| Axis | Default |
|---|---|
| Read | everything, minus the secret list |
| Write | into the overlay upper or an `rw` grant; host `$HOME` untouched |
| Secrets | `~/.ssh`, `~/.gnupg`, `~/.aws`, … are **empty** on Linux; on macOS reads fail with EPERM (Seatbelt has no blanking primitive) |
| Exec surface | rc files / autostart / systemd user units readable, writes fail or vanish |
| IPC | no session dbus, no docker/podman socket, no `sudo`/`pkexec`, no `uinput` |
| Kernel | new pid/ipc/net/uts/user ns, `CapEff=0`, nested userns off, seccomp cuts `ptrace`/`keyctl`/`mount`/`open_by_handle_at` |
| Environment | `--clearenv` + allowlist; `*_TOKEN` / `*_API_KEY` / `SSH_AUTH_SOCK` never inherited |

## Usage

```bash
boxpi run agent  -- ./some-untrusted-binary      # box it, state persists per key
boxpi run game   -- steam
boxpi run agent  --dry-run -- ./game            # print the summary + bwrap argv only
boxpi learn agent -- ./some-app                 # derive suggested apps/<app>.toml grants
boxpi probe agent                               # boundary self-test (red/green)
boxpi doctor                                    # dependencies and capabilities
boxpi du                                        # size of every persist key
boxpi forget game:steam                         # drop one key's state
```

Profiles: `game` / `agent-gui` / `browser` / `productivity` / `agent` /
`untrusted`. Full option list: `boxpi --help`.

A few things worth knowing:

```bash
# GPU compute without a display: the agent profile grants /dev/dri/renderD*
boxpi run agent -- ./inference --ngl 99

# Needs to draw a window? That also hands over the host clipboard (A3, measured).
boxpi run agent-gui -- cargo run

# Keep pi's runtime state shared with the host while host config/extensions stay read-only
boxpi run agent --app pi -- pi
```

`boxpi probe <profile>` runs the sandbox twice: once for the boundary check
batch, once with a GPU helper as the payload. The GPU check is not `vulkaninfo`
— it dispatches a 4096-element compute shader and verifies the results, then
builds an EGL surfaceless GL context, clears and reads back a pixel (on macOS it
compiles a Metal kernel, dispatches it and renders/reads back an offscreen
texture). MacOS additionally runs an AppKit window + own-view PNG screenshot
helper: display profiles must connect to WindowServer and produce a PNG, while
`display = "none"` profiles must fail closed. That is how "the GPU silently
fell back to llvmpipe" or "display quietly disappeared" gets caught instead of
shipped. On Linux the boundary batch also proves applied rlimits
(`CORE=0`/`FSIZE`/`NOFILE`/`CPU`), that a `ro` host view is readable while
writes never reach the host, that `cache=shared` writes through to the host
while `cache=private` stays host-hidden, and the hardened `narrow` rejections.

## Configuration

```
~/.config/boxpi/profiles/<name>.toml          replace a built-in profile wholesale
~/.config/boxpi/apps/<key>.toml               compatibility patch (additive only)
~/.local/state/boxpi/<key>/{upper,work,home}  overlay state per persist key
~/.local/state/boxpi/log/<ts>-<key>.json      audit log (keeps the last 200)
```

An `apps/<program>.toml` file is a **compatibility patch, not a profile**:

| Field | Meaning |
|---|---|
| `profile` | optional; "this patch was reviewed against that posture", refuses to run otherwise |
| `passthrough` | real writable bind of a host directory, mounted **before** masks |
| `ro` | read-only host view: reads come from the host, writes never reach it (Linux tmp-overlay / macOS symlink + deny) |
| `rw` | ordinary writable grant (data dirs). Nested `ro`/`rw` paths are ordered by depth, so the more specific path wins |
| `devices` | additional devices (add only) |
| `env` | extra env vars (literals, `~/` expanded, never inherited) |
| `narrow` + `reason` | app-scoped unmasking of a default secret mask: must name an existing, actually-masked regular file, must justify it, and identity/credential trees are never unmaskable |
| `mach` / `mach_prefixes` | macOS only: add-only mach-lookup grant for an app (exact global names, or prefixes ending in `.`). Clipboard / keychain (`securityd`) / TCC / window-server services are a hard blacklist and a prefix that would cover one is refused; grants are printed in the summary, and hard denies stay last in the SBPL |

```toml
# ~/.config/boxpi/apps/pi.toml
profile     = "agent"
ro          = ["~/.pi", "~/.pi/agent/extensions", "~/.pi/agent/settings.json", "~/.pi/agent/AGENTS.md"]
rw          = ["~/.pi/agent", "~/Projects"]     # runtime state; ro children still protected
narrow      = ["~/.pi/agent/auth.json"]        # this app only
reason      = "pi inside the box needs its own credentials to start a model"
```

`passthrough` is state sharing, not a security feature: the host and the box
write the same directory. Prefer `ro` + a narrow `rw` subdirectory for tools
like pi: host extensions, settings and `AGENTS.md` stay read-only, while
sessions/caches are shared. For untrusted programs use the overlay instead.

Profiles also have `cache = "private" | "shared"` (default `private`).
`shared` makes existing package-cache directories (`~/.cache/pip`, `~/.cache/uv`,
`~/.cache/node-gyp`, `~/.npm/_cacache`, `~/.cargo/registry`, `~/.cargo/git`,
`~/.bun/install/cache`, Homebrew/pnpm caches, …) writable and shared with the host
(and linked into the private macOS HOME);
`mask_read` still wins over a shared cache. `agent` and `agent-gui` use
`shared`; `browser`, `productivity`, `game` and `untrusted` stay `private`.

Note that `home = "overlay-persist"` means writes land in
`~/.local/state/boxpi/<key>/upper`, which the host cannot see. `boxpi run`
reports the count and the top directories at exit; `--passthrough` (share a
whole directory) or `narrow` (unmask one file) is how you opt out.

## Learning an app patch (`boxpi learn`)

`boxpi learn <profile> [run options] -- <command...>` runs the command once
under the **unchanged** policy and prints a suggested
`~/.config/boxpi/apps/<program>.toml` patch for a human to review:

- **macOS**: Seatbelt `deny` reports are read from the unified log (`log stream`),
  filtered to the payload's process group, then classified: denied writes under
  `$HOME` become `rw` suggestions (nearest existing directory, never `$HOME`
  itself), denied runs under the exec surface are reported as mask wins,
  non-hard masked file reads become `narrow` candidates (hard secrets are listed
  as never unmaskable), concrete `mach-lookup` names become a `mach = [...]`
  suggestion (hard-denied services and `mach-register` stay in the
  profile-level bucket), and everything an `apps/*.toml` cannot express
  (`network-*`, and backend gaps such as `file-ioctl` for terminal raw mode) is
  reported separately. It also snapshots the private HOME before and
  after the run and reports new entries that shadow an existing host path — e.g.
  an extension creating `~/.local/share/opencode-console` privately while the
  host copy (and its sign-in) exists.
- **Linux**: there is no Seatbelt-style deny log; learn reports the writes that
  landed in the overlay upper (host-invisible) from the existing upper diff.
- Learn never edits profiles or app files and never relaxes the sandbox: it
  observes the run you would have done anyway. For fresh-state observations use
  `--ephemeral` or a new `--name`.
- Limits: denials from grandchildren shorter than the ~25 ms PID sampling can be
  missed; a missing host path that causes neither a denial nor a new private
  entry is invisible to learn.

## Resource limits

| Layer | Platform | Catches | Set by |
|---|---|---|---|
| `systemd-run --user --scope`: `MemoryMax` / `MemorySwapMax=0` / `TasksMax` / `CPUQuota` | Linux | memory, fork bombs, CPU | profile `mem_max`/`tasks_max`/`cpu_quota`, or `--mem/--tasks/--cpu` |
| bwrap `--size` on `/tmp`, `/var/tmp` | Linux | temp dirs filling up | profile `tmpfs_size` |
| `RLIMIT_FSIZE` / `RLIMIT_CORE=0` / `RLIMIT_NOFILE` / `RLIMIT_CPU` | both | one huge file, core dumps, fd exhaustion, per-process CPU time | profile `fsize`/`nofile`/`cpu_time` |
| `RLIMIT_NPROC` (per-UID baseline + `tasks_max`) | macOS | fork/process explosion | profile `tasks_max` |
| sampled parent watchdog (500 ms) on RSS and private tmp / ephemeral HOME | macOS | memory and private-tmp growth (no cgroup/quota) | profile `mem_max`/`tmpfs_size` |

Defaults: `untrusted` 2G/256 tasks/512M tmp/1G fsize plus
`cpu_time=600`/`nofile=1024`; `agent*` / `browser` / `productivity`
12G/2048/2G/8G; `game` unlimited. `MemorySwapMax=0` matters: with zram on, a
bare `MemoryMax` lets a 4G allocation succeed. Termination is not instant — it
depends on `systemd-oomd` (SIGTERM → 143) or the kernel OOM killer
(SIGKILL → 137).

## Requirements

Linux: `bwrap` (bubblewrap), unprivileged user namespaces (kernel ≥ 6.10
recommended, so nested userns can be disabled), optionally `xdg-dbus-proxy`
(`dbus = "portals"`) and `Xwayland` (`display = "wayland+x11"`).

macOS: the built-in `/usr/bin/sandbox-exec` (Seatbelt) and `/usr/bin/env`.
macOS has no overlayfs, mount/pid/net namespaces, seccomp, Wayland/X11 or
systemd cgroups, so `home = "overlay-persist"` maps to `dir-persist`, writes to
masked/exec-surface paths fail with EPERM instead of vanishing, and resource
limits are rlimits plus a sampled RSS/private-tmp watchdog. `devices` GPU grants
map to IOKit + Metal shader compiler access (compute/offscreen rendering works
without a display); `display != none` maps to a WindowServer connection plus the
LaunchServices/AppKit bootstrap services (and the `browser` profile gets them
even headless) while the pasteboard/securityd stay denied and Screen Recording
remains gated by TCC. Firefox's inner sandbox is disabled via `MOZ_DISABLE_*`
because Seatbelt forbids nested sandbox-init (A16). Every mapping is printed in
the launch summary and reported by `boxpi probe`.

`boxpi doctor` marks each dependency ok / MISSING (and Linux-only capabilities
as INFO on macOS).

## Development

```bash
cargo build
cargo test                 # policy parsing + seatbelt profile shape (+ seccomp on Linux)
./target/debug/boxpi doctor
./target/debug/boxpi probe agent
```

```
src/policy.rs          profiles / mask tables / resolution (the data layer)
src/backend/bwrap.rs   Spec -> argv (mount order = boundary.md I4)        [Linux]
src/backend/seatbelt.rs Spec -> SBPL profile + sandbox-exec argv          [macOS]
src/seccomp.rs         hand-written cBPF, no libseccomp dependency        [Linux]
src/portals.rs         xdg-dbus-proxy interface allowlist
src/probe.rs           boundary self-test (host half + in-box half)
src/learn.rs           deny-trace classifier + app-patch suggestions (`boxpi learn`)
src/state.rs           overlay lease (flock) / du / forget / audit log
src/envs.rs            environment allowlist
src/doctor.rs          dependency and capability probe
```

## Status and gaps

- The `seatbelt` (macOS) backend is implemented (`sandbox-exec -p` SBPL).
  macOS has no overlayfs: `overlay-persist` maps to `dir-persist` and
  `overlay-ephemeral` to a fresh private HOME wiped at launch; real `$HOME` is
  never made writable. Masked paths fail reads with EPERM (not empty content),
  exec-surface writes fail with EPERM, Wayland/X11/dbus-portals/seccomp/userns
  are Linux-only and grant nothing on macOS (each prints a note). Container
  sockets are denied at both the file and Unix-socket network layers. Resource
  limits use NPROC/CPU/FSIZE/NOFILE/CORE rlimits plus the sampled RSS/private-tmp
  watchdog; `cpu_quota` stays Linux-only. Non-ephemeral runs can write the
  per-user Darwin temp dir (Foundation tools ignore TMPDIR); `overlay-ephemeral`
  runs never get that host write grant.
- `dbus = "portals"` allows FileChooser/OpenURI/Settings/Notification/Inhibit/
  ProxyResolver/Request. ScreenCast, RemoteDesktop, InputCapture, Location and
  Camera are never allowed.
- X11 only exists as a nested Xwayland inside the box; it fixes X clients
  spying on each other, not the clipboard.
- `audio = "full"` includes the microphone; output-only is not implemented.
- 32-bit (multilib) payloads are not covered by the seccomp filter under
  `std`, and are killed under `strict`.
- `boxpi learn` derives suggested `apps/*.toml` grants from a run: macOS reads
  Seatbelt denials from the unified log and snapshots the private HOME; Linux
  reports overlay-upper writes (no deny log). It only prints suggestions for
  human review and never edits files or relaxes the policy.
- On macOS's private HOME, explicit `passthrough`/`ro`/`rw`/`narrow` grants
  under `$HOME` (including profile `cache = "shared"` package caches) are
  symlinked into the private HOME so `$HOME/.pi` keeps Linux semantics;
  pre-existing container-local entries are renamed `<name>.boxpi-local` instead
  of deleted. `ro` symlinks read the host but writes never reach it.
- macOS GPU/display support is verified end-to-end: Metal compute + offscreen
  render (gated by `devices` GPU, denied in `untrusted`), AppKit window +
  own-view screenshot for display profiles, fail-closed WindowServer for
  `display = "none"`. Pasteboard remains unreachable even with a display;
  global desktop capture (`screencapture`) still needs TCC Screen Recording and
  is never granted by boxpi. LaunchServices/AppKit bootstrap services are
  granted to non-`untrusted` display profiles and the `browser` profile
  (including headless browsers — accepted gap A16: in-box code can ask the host
  to open applications; keep untrusted binaries in `untrusted`). Firefox's
  inner sandbox is disabled via `MOZ_DISABLE_*` because Seatbelt forbids nested
  sandbox-init. Headless Firefox screenshot and GUI Firefox liveness were
  verified in the `browser` profile.
- macOS has no cgroup/memory quota: `mem_max` and `tmpfs_size` use a sampled
  500 ms parent watchdog (process-tree RSS and private tmp / ephemeral HOME),
  `tasks_max` maps to per-UID `RLIMIT_NPROC` above the current user-process
  baseline, `cpu_time` to `RLIMIT_CPU`, and `fsize`/`nofile`/`core` rlimits
  apply. There is no total disk quota; `cpu_quota` is systemd-only and prints a
  note. With `net = "host"`, host localhost services are reachable (same A5 as
  Linux); use `net = "none"` for untrusted programs.
