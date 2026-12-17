# boxpi

**Named environments for untrusted and semi-trusted tools — powered by bubblewrap (Linux) and Seatbelt (macOS).**

boxpi turns "which files may this program read, which may it write, what may it talk to" into reviewable TOML, then launches it inside the system's own sandbox. Create an environment once, enter it from any directory, and every tool inside shares the same HOME, grants and lease. It is not a container: no image, no daemon, no namespaces of its own — just a compiled policy around your processes.

English | [中文](README.zh.md)

## The model

Three small pieces:

- **Profile** — the security posture (`agent`, `game`, `browser`, …): home model, display, devices, resource limits.
- **Environment** — a named workspace (`envs/<name>.toml`): a profile plus additive grants (`ro`, `rw`, `narrow`, `env`, …), with its own persistent HOME and persist key `<profile>:<name>`.
- **App patch** (`apps/<program>.toml`) — an optional compatibility patch applied by `boxpi run` when launching that program ad hoc.

An environment is data, not a running daemon. `boxpi enter <name>` compiles its policy once and starts your shell (or a command) inside it. All commands then share one HOME and one set of grants. A single-writer lease protects that state, so open multiple shells with tmux outside boxpi.

`enter` never adds the current directory to `rw`. Workspaces are explicit: `rw = ["~/projects"]` in the environment file, `--rw PATH`, or `--cwd-rw` for a one-off.

## Quick start

```bash
cargo install boxpi --version 0.2.0   # or: cargo install --path .
```

### A development environment

```bash
boxpi create agent --name dev --rw '~/projects'
# migrate an existing app patch instead of starting empty:
# boxpi create agent --name dev --from-app pi --rw '~/projects'

boxpi probe dev        # boundary self-test for the merged policy
boxpi enter dev        # interactive shell in ~/.config/boxpi/envs/dev.toml
```

Inside, `pi`, `git`, `wrangler`, `cf`, `mcpgw`, `xcodebuild` and friends run against the same private HOME and the same explicit grants. A minimal workspace:

```toml
# ~/.config/boxpi/envs/dev.toml
profile = "agent"
rw = ["~/projects", "~/.pi/agent"]
ro = ["~/.pi", "~/.config/mcpgw"]
narrow = ["~/.pi/agent/auth.json"]
reason = "pi's own credentials are self-access inside this environment"
```

Add only what your tools need. On macOS, wrangler/Xcode state is shared with `rw = ["~/Library/Preferences/.wrangler", "~/Library/Developer/Xcode"]` and the matching `mach` grants; cf keeps its OAuth store in the box-local HOME (macOS Keychain stays closed). Details and recipes live in the [environment guide](docs/environments.md) and the [boundary](docs/boundary.md).

### A game environment

```bash
boxpi create game --name play
boxpi enter play -- steam      # or: boxpi enter play -- ~/Games/SomeGame
```

The `game` profile already provides display, audio, GPU, gamepad input and writable `~/Games`, `~/.steam`, `~/.wine` paths. Add extra mods or saves explicitly:

```bash
boxpi create game --name play --rw '~/Games/Mods'
boxpi enter play
```

## Command map

| Command | Purpose |
|---|---|
| `boxpi create <profile> --name <env>` | write an environment (`--from-app`, `--rw`, `--ro`, `--force`) |
| `boxpi enter <env> [-- cmd...]` | shell or command in the environment (`--rw`, `--ro`, `--cwd-rw`) |
| `boxpi probe <profile\|env>` | red/green boundary self-test for a profile or environment |
| `boxpi run <profile> [options] -- <cmd...>` | one-off run; per-program app patch by default |
| `boxpi learn <profile> [options] -- <cmd...>` | observe one run and suggest app-patch grants |
| `boxpi du` / `boxpi forget <key>` | inspect / delete state for a persist key |
| `boxpi doctor` | check host dependencies and capabilities |

## Configuration

```
~/.config/boxpi/envs/<name>.toml              named environment (recommended)
~/.config/boxpi/apps/<program>.toml           per-program compatibility patch
~/.config/boxpi/profiles/<name>.toml          replace a built-in profile
~/.local/state/boxpi/<key>/{upper,work,home}  persistent state per key
```

Environment and app-patch files are additive and fail closed: unknown keys are errors, and secret masks, identity trees and hard-denied services can never be unmasked. The full schema, migration recipes, security rules, resource limits and platform notes live in [docs/environments.md](docs/environments.md); the boundary itself is [docs/boundary.md](docs/boundary.md).
