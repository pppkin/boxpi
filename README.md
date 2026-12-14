# boxpi

**A policy compiler, launcher and self-tester for bubblewrap sandboxes.**

One profile file in, one `bwrap` command line out — plus everything a shell
script around bwrap cannot do: a compiled seccomp filter, launch-time discovery
(wayland socket name, controller nodes, dbus proxy socket), an overlay lease per
app, and a probe suite that re-proves the boundary on your machine.

English | [中文](README.zh.md)

## Background

Running a binary you downloaded, an AI agent, a game mod, or a build script means
handing it your SSH keys, your session bus, your clipboard and your dotfiles.
Containers solve that by demanding you package the program first. Hand-written
bwrap wrappers solve it for one program and then rot.

boxpi does not invent isolation: bubblewrap is the isolation. boxpi turns "which
files may this program read, which may it write, what may it talk to" into a
reviewable data file, and makes every claim in it testable.

The boundary itself — threat model, mask tables, accepted gaps — is
[docs/boundary.md](docs/boundary.md). Code implements it; when they disagree,
the document wins.

## Goals

- **The host filesystem is never written**, except through explicit `rw` grants.
- **Secrets are empty content** inside the box, not hidden paths — a masked
  `~/.ssh` is a readable but empty directory.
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
| Secrets | `~/.ssh`, `~/.gnupg`, `~/.aws`, … are **empty** inside |
| Exec surface | rc files / autostart / systemd user units readable, writes fail or vanish |
| IPC | no session dbus, no docker/podman socket, no `sudo`/`pkexec`, no `uinput` |
| Kernel | new pid/ipc/net/uts/user ns, `CapEff=0`, nested userns off, seccomp cuts `ptrace`/`keyctl`/`mount`/`open_by_handle_at` |
| Environment | `--clearenv` + allowlist; `*_TOKEN` / `*_API_KEY` / `SSH_AUTH_SOCK` never inherited |

## Usage

```bash
boxpi run agent  -- ./some-untrusted-binary      # box it, state persists per key
boxpi run game   -- steam
boxpi run agent  --dry-run -- ./game            # print the summary + bwrap argv only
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

# Keep sessions shared with the host instead of hidden in the overlay
boxpi run agent --passthrough ~/.pi -- pi
```

`boxpi probe <profile>` runs the sandbox twice: once for the boundary check
batch, once with a GPU helper as the payload. The GPU check is not `vulkaninfo`
— it dispatches a 4096-element compute shader and verifies the results, then
builds an EGL surfaceless GL context, clears and reads back a pixel. That is how
"the GPU silently fell back to llvmpipe" gets caught instead of shipped.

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
| `rw` | ordinary writable grant, mounted **after** masks (data dirs) |
| `devices` | additional devices (add only) |
| `env` | extra env vars (literals, `~/` expanded, never inherited) |
| `narrow` + `reason` | app-scoped unmasking of a default secret mask: must name a file, must justify it, identity material is never unmaskable |

```toml
# ~/.config/boxpi/apps/pi.toml
profile     = "agent"
passthrough = ["~/.pi"]                        # sessions shared with the host
narrow      = ["~/.pi/agent/auth.json"]        # this app only
reason      = "pi inside the box needs its own credentials to start a model"
env         = { PI_CODING_AGENT_SESSION_DIR = "~/.pi/agent/sessions" }
rw          = ["~/Projects"]
```

`passthrough` is state sharing, not a security feature: the host and the box
write the same directory. For untrusted programs use the overlay instead.

Note that `home = "overlay-persist"` means writes land in
`~/.local/state/boxpi/<key>/upper`, which the host cannot see. `boxpi run`
reports the count and the top directories at exit; `--passthrough` (share a
whole directory) or `narrow` (unmask one file) is how you opt out.

## Resource limits

| Layer | Catches | Set by |
|---|---|---|
| `systemd-run --user --scope`: `MemoryMax` / `MemorySwapMax=0` / `TasksMax` / `CPUQuota` | memory, fork bombs, CPU | profile `mem_max`/`tasks_max`/`cpu_quota`, or `--mem/--tasks/--cpu` |
| bwrap `--size` on `/tmp`, `/var/tmp` | temp dirs filling up | profile `tmpfs_size` |
| `RLIMIT_FSIZE` / `RLIMIT_CORE=0` / `RLIMIT_NOFILE` | one huge file, core dumps, fd exhaustion | profile `fsize`/`nofile` |

Defaults: `untrusted` 2G/256/512M/1G; `agent*` / `browser` / `productivity`
12G/2048/2G/8G; `game` unlimited. `MemorySwapMax=0` matters: with zram on, a
bare `MemoryMax` lets a 4G allocation succeed. Termination is not instant — it
depends on `systemd-oomd` (SIGTERM → 143) or the kernel OOM killer
(SIGKILL → 137).

## Requirements

`bwrap` (bubblewrap), unprivileged user namespaces (kernel ≥ 6.10 recommended,
so nested userns can be disabled), optionally `xdg-dbus-proxy` (`dbus =
"portals"`) and `Xwayland` (`display = "wayland+x11"`). `boxpi doctor` marks
each of them ok / MISSING.

## Development

```bash
cargo build
cargo test                 # policy parsing + seccomp program shape
./target/debug/boxpi doctor
./target/debug/boxpi probe agent
```

```
src/policy.rs          profiles / mask tables / resolution (the data layer)
src/backend/bwrap.rs   Spec -> argv (mount order = boundary.md I4)
src/seccomp.rs         hand-written cBPF, no libseccomp dependency
src/portals.rs         xdg-dbus-proxy interface allowlist
src/probe.rs           boundary self-test (host half + in-box half)
src/state.rs           overlay lease (flock) / du / forget / audit log
src/envs.rs            environment allowlist
src/doctor.rs          dependency and capability probe
```

## Status and gaps

- The `seatbelt` (macOS) backend is a trait and a mapping table only; macOS has
  no overlayfs (boundary.md §6.5).
- `dbus = "portals"` allows FileChooser/OpenURI/Settings/Notification/Inhibit/
  ProxyResolver/Request. ScreenCast, RemoteDesktop, InputCapture, Location and
  Camera are never allowed.
- X11 only exists as a nested Xwayland inside the box; it fixes X clients
  spying on each other, not the clipboard.
- `audio = "full"` includes the microphone; output-only is not implemented.
- 32-bit (multilib) payloads are not covered by the seccomp filter under
  `std`, and are killed under `strict`.
- `boxpi learn` (deriving `apps/*.toml` from a trace) is not implemented.
