# boxpi security boundary v1 (Linux / bubblewrap 0.13.1)

> Status: **frozen discussion outcome**. The implementation must satisfy the
> invariants below; code that contradicts this document is a bug.
> Environment all measurements come from: CachyOS / kernel 7.3.8-cachyos /
> bwrap 0.13.1 / Wayland (KWin) + Xwayland / unprivileged userns available /
> `landlock,yama` in the LSM list.

English | [中文](boundary.zh.md)

## 0. Decision record

| Item | Decision |
|---|---|
| Default `$HOME` | **overlay-persist** (reads the real files, writes into `~/.local/state/boxpi/<key>/upper`) |
| D-Bus | **masked entirely by default**; `dbus = "portals"` goes through an interface-level `xdg-dbus-proxy` allowlist |
| Graphics | **Wayland only**; when X is needed, a **nested Xwayland** runs inside the box |
| Network | **host by default**; `--net none` is a manual downgrade |
| Shape | **CLI only** (`boxpi run/probe/doctor/du/forget`), no GUI, no tray |
| Backend | **v1 ships `bwrap` only**; `seatbelt` keeps a `trait Backend` and a mapping doc, nothing more |
| Containers | **no podman/docker for agent/untrusted** (the socket is never granted, see §5) |
| Per-app override | `apps/<program>.toml` is a **compatibility patch**: `passthrough`/`rw`/`devices`/`env` add only; `narrow` unmasking must name a file and give a `reason`; identity material (hard blacklist) is never unmaskable |
| Division of labour | profile = security posture (constant, human-reviewed); app = compatibility (linear, mechanically derivable, later generatable by `learn`) |
| Non-goals | no daemon, no setuid, no FUSE/LD_PRELOAD/ptrace fake isolation, no general-purpose sandbox DSL, no GUI, no packaging |

## 1. Threat model

**Defends against**: a program that is injected into or simply wrong (a hostile
README, a game mod, a binary grabbed off the internet, an AI agent hallucinating)
and then ① leaks credentials ② persists something on the host that runs at next
login or next build ③ takes lateral control (dbus/systemd/X11/podman driving the
host) ④ destroys something irreversibly.

**Does not defend against**: kernel/driver 0-days, the user typing their password
into the box, resource exhaustion (§6.7), "plant a payload inside the box and wait
until you run it outside" (A6).

## 2. Three axes

| Axis | Default | Reason |
|---|---|---|
| Read | open (`/` and `$HOME` readable) | reading the wrong file wastes time, it is not an incident |
| Write | **only the overlay upper or an explicit `rw` grant** | "forbidden to write" is an infinite set; "allowed to write" is finite |
| IPC / devices | enumerated capabilities, unenumerated = absent | the only entrance for lateral control |

## 3. Invariants (the implementation must satisfy these)

- **I1** The host filesystem is never written. The **only** host write entry
  points are the `rw` grants in the policy (and the overlay upper, which lives on
  the host but is not written by the sandbox directly).
- **I2** Every path in `mask_read` has **empty content** inside the box (not
  "does not exist").
- **I3** Undeclared capabilities are not granted; an unknown key in a policy file
  is a **fail-closed** error and exit.
- **I4** argv order is fixed: `base ro-bind` → `$HOME overlay` → `passthrough` →
  `secret masks` → `exec-surface masks` → `rw grants` → `devices` →
  `runtime (XDG/dbus/wayland)` → `setenv` → `COMMAND`.
  (`passthrough` must come **before** the masks, otherwise "share this whole
  directory" cancels the single-file masks inside it; `rw` comes after the masks
  and is meant for pure data directories.)
- **I5** Failures must be loud: `--dry-run` prints the full argv; launch prints
  the effective boundary summary on stderr; `boxpi probe` re-checks every claim.
- **I6** Mask side effects must be explained: if a masked path yields
  EACCES/EROFS, the launcher names it in the summary as "this is policy, not
  breakage".

## 4. Three masking primitives (measured, see appendix)

| Intent | bwrap primitive | Behaviour inside | Used for |
|---|---|---|---|
| secret unreadable | `--ro-bind-data 0 <file>` / `--tmpfs <dir>` | 0 bytes / empty dir | `mask_read` |
| read as-is, write vanishes | `--overlay-src P --tmp-overlay P` | content normal, writes go to tmpfs | `mask_write` directories |
| read as-is, write errors | `--ro-bind P P` | write → EROFS (loud) | `mask_write` files |

Two measured dead ends (do not retry):

- `--ro-bind /dev/null <file>` for "silently discard writes" → **impossible**:
  bwrap's mounts carry `nodev`, so opening that character device inside the box
  gives EACCES.
- `--tmp-overlay <single file>` → **impossible**: "Destination is not a directory".
- ⇒ **file-level "writes vanish" does not exist in bwrap.** You can only have
  tmp-overlay on a directory (writes vanish), an emptied file
  (`--ro-bind-data 0`), or a read-only file (`--ro-bind`, writes EROFS). To blank
  one file inside a directory: tmp-overlay the parent, then stack
  `--ro-bind-data 0` on the file (later in the order).

## 5. Path boundary

| Target | How |
|---|---|
| `/` | `--ro-bind / /` (`/etc`, `/usr`, `/boot`, `/lib`, `/var/lib` all ro; `CapEff=0` in the box, `mount` → EPERM) |
| `$HOME` | `--overlay-src ~ --overlay <upper> <work> ~` |
| `~/.local/state/boxpi` | `--tmpfs` after the overlay (otherwise the box can read and tamper with its own upper, and read other apps' uppers) |
| `/tmp`, `/var/tmp` | fresh `--tmpfs` (the host `/tmp` has X sockets, ICE-unix, app `.sock` files, key-value files) |
| `/run/user/$UID` | fresh `--tmpfs`, then bind single sockets (`bus`/`at-spi`/`pipewire-0-manager`/`gnupg`/`doc`/`p11-kit`/`systemd`/`varlink`/`dconf` are **all denied by default**) |
| `/dev` | `--dev` minimal set + explicit grants (`dri`/`dri/renderD*`/`snd`/`input/event<N>`/`nvidia*`); `uinput` never |
| `/proc` | `--proc /proc` + `--unshare-pid` (host processes invisible) |
| `/dev/shm` | `--unshare-ipc` (otherwise strings in other processes' shared memory are readable) |
| `/sys`, `/run/udev` | `ro-bind` (udev on demand; Steam Input / SDL need it) |
| `docker.sock` / podman socket | never bound (on this machine it is a symlink to `/run/podman/podman.sock`); `agent`/`untrusted` additionally mask `/run/podman`, `/run/docker*`, `~/.local/share/containers` |
| host X11 socket | never bound by default |
| network | `--unshare-all --share-net` (default); `--net none` drops `--share-net` |

## 6. Three hard constraints of `$HOME = overlay-persist`

1. **Mutual exclusion**: the same upper cannot be mounted by two bwraps at once
   (measured EBUSY; a different workdir does not help). → every persist key
   (default `<profile>:<app>`) takes a `flock`; without the lock the launcher
   **exits with an error** and points at `--ephemeral`.
2. **The upper must be hidden**: `~/.local/state/boxpi` lives under `$HOME`, so
   without masking, a box could read another app's upper (which may hold its own
   tokens) and could write directly into its own upper and corrupt the overlay.
3. **Persistence carries this run's writes into the next session** (inside the
   box only; the host `$HOME` stays clean). Therefore the **exec surface gets an
   extra layer of masking** (defence in depth, not the only line):
   `~/.bashrc` `~/.zshrc` `~/.zshenv` `~/.profile`
   `~/.config/fish/{config.fish,functions}` `~/.config/environment.d`
   `~/.config/autostart` `~/.local/share/applications` `~/.config/systemd/user`
   `~/.local/share/systemd/user` `~/.config/plasma*` `~/.local/share/kwin/scripts`
   `~/.config/sway/config` `~/.config/hypr` `~/.config/waybar` `~/.config/tmux`
   `~/.vimrc` `~/.config/nvim` `~/.emacs.d` `~/.gitconfig` `~/.ssh/config`
   `~/.cargo/config.toml` `~/.config/pip/pip.conf` `~/.npmrc` `~/.local/bin`
   `~/.xinitrc`. Directories use tmp-overlay (writes vanish); files use
   `--ro-bind` (write → EROFS).

## 6.5 The `home` backend: what overlay needs, and what to do without it

**In one sentence**: overlay is **not part of the security boundary**. It is a
"persistence + compatibility" optimisation. The security properties come from
`--ro-bind / /` + masks + capability enumeration. Without overlay, security is
unchanged; you only lose "I can write and keep it".

Overlayfs is a VFS-level union mount, **independent of the underlying fs type**;
every constraint is on the **upperdir**:

| fs holding the upper | Usable | Condition / note |
|---|---|---|
| ext4 | ✅ | `user.*` xattr enabled by default, nothing special |
| xfs | ✅ | needs `ftype=1` (the default since 2016) |
| btrfs | ✅ measured | bwrap passes `userxattr` for you; copy-up fragmentation is real |
| tmpfs | ✅ | this is what `overlay-ephemeral` uses |
| f2fs / anything above on LUKS/dm-crypt | ✅ | transparent |
| zfs | ❌ | unsupported by overlayfs upstream (xattr/d_type/rename semantics) |
| vfat / exfat / ntfs3 | ❌ | no user xattr, and whiteouts cannot be stored |
| NFS / CIFS / sshfs | ❌ | explicitly unsupported by overlayfs |
| most FUSE | ❌ | no d_type / xattr / whiteout |

Four hard requirements on the upper (= the probe items): `user.*` xattrs,
`readdir` with `d_type`, the ability to store a **whiteout** (measured: a 0,0
character device, which rules out the vfat family), and workdir on the **same fs**
as upper.

**Degradation ladder** (capability probing, never guessing by fs name):

1. `overlay-persist` — `--overlay`
2. `overlay-ephemeral` — `--tmp-overlay` (tmpfs upper, works on any fs)
3. `dir-persist` — one private HOME per app
   (`~/.local/state/boxpi/<key>/home` bind-mounted as `$HOME`); the real `$HOME`
   can optionally be ro-bound to `/host-home`; **no overlay needed**
4. `ro` + `rw` grants — the universal fallback, any fs, any platform

`boxpi run` / `boxpi doctor` use a **real mount probe** (run
`--overlay-src … --overlay … /bin/true` against the actual target); on failure
they degrade and state "why it degraded + where we are now" (I5). The `home` key
in a policy is an **intent**; the actual mode is decided by the probe and can be
overridden with `--home <mode>`.

**macOS has no overlayfs**: the kernel has no union mount (union mounts were
removed long ago, and APFS does not provide one). There you can only **deny**, not
**redirect**:

| macOS mechanism | Can do | Cannot do |
|---|---|---|
| seatbelt `(deny file-write*)` + subpath allowlist | fail writes | redirect writes to a shadow layer |
| one HOME directory per app | isolate state | app cannot see user dotfiles (= a fresh install) |
| APFS `clonefile(2)` | CoW snapshot at launch time | not a union mount: needs a full tree walk, later changes to the real home are invisible |
| App Sandbox container (entitlement + signature) | system-level redirection, closest to overlay | only for signed `.app` bundles, cannot wrap arbitrary binaries (needs a wrapper .app) |

⇒ `home` must be "intent + backend mapping + probe degradation", and **must not**
encode bwrap-specific semantics in the policy. The `seatbelt` backend maps
`overlay-persist` to `dir-persist` or **fails hard** (depending on `allow_degrade`
in the policy). It must **never silently degrade to a writable real `$HOME`**.

## 6.6 State ownership: `passthrough` and `narrow`

The side effect of overlay is that **in-box state is invisible to the host**. For
tools used on both sides at once (pi, editors, browser profiles) that is friction,
not a security requirement, and must be handled explicitly:

| Primitive | Semantics | Where | Example |
|---|---|---|---|
| `passthrough = ["~/.pi"]` | real writable bind of a host directory, mounted **before** masks | app file / `--passthrough` | pi sessions are the host's sessions |
| `rw = ["~/Projects"]` | ordinary writable grant after the masks | profile / app / `--rw` | data directories |
| `narrow = ["~/.pi/agent/auth.json"]` | remove one entry from `mask_read`, **app scope only** | app files only | pi in the box needs its own credentials |

Four constraints on `narrow` (any one missing = fail closed):

1. **Name a concrete file**: `narrow = ["~/.ssh"]` is refused; only files.
2. **`reason` is mandatory**: it appears in the launch summary and the audit log.
3. **Only `mask_read` can be undone**, never the exec surface (that is the
   persistence surface, unrelated to credentials).
4. **The hard blacklist is never unmaskable**: `id_*`, `*.pem`, `*.key`,
   `~/.gnupg/**`, `~/.password-store`, `keyrings`, `key4.db`, `logins.json`,
   `~/.aws/credentials`.

**Why the scope is the app and not global**: `boxpi run agent -- ./untrusted`
never inherits `pi.toml`'s `narrow`. "pi inside the box can read pi's
credentials" is **self-access**, not a leak; what is isolated is "some other
program reading pi's credentials".

**Own the side effects**: `passthrough` = real sharing = host and box writing the
same directory. If the program has no locking of its own (pi does not), run them
staggered, or passthrough only an append-only subdirectory (such as
`~/.pi/agent/sessions`) and point `PI_CODING_AGENT_SESSION_DIR` at it.

**Silent divergence must become visible**: at exit, if the upper gained files,
`run` prints the count and the top three locations and suggests `--passthrough`.
This changes no security property, it is pure UX — but it is the line between
"the program runs" and "the program is usable".

## 6.7 Resource limits (availability risk, not a secrecy boundary)

| Mechanism | Where | Catches |
|---|---|---|
| `systemd-run --user --scope -p MemoryMax= -p MemorySwapMax=0 -p TasksMax= -p CPUQuota=` | re-execs the **whole** of boxpi into a scope (`BOXPI_SCOPED=1` prevents recursion) | memory, task count, CPU |
| `--size` on `--tmpfs /tmp /var/tmp` | bwrap | temp directories filling up |
| `RLIMIT_CORE=0` / `RLIMIT_FSIZE` / `RLIMIT_NOFILE` | parent `pre_exec` (bwrap has no rlimit options) | one huge file, core dumps, fd exhaustion |

**`MemorySwapMax=0` is mandatory**: zram on this machine absorbs the overflow, so
a 4G allocation succeeds under a bare `MemoryMax` (measured). With it, the same
allocation is killed within 1s.

**Termination is not uniform, and the docs should say so**: `systemd-oomd` is
active here, so a hit SIGTERMs the whole scope (exit code **143**); if oomd's
pressure window (30s by default) misses it, the kernel OOM killer sends SIGKILL
(**137**). One run took 90s to die — the limit holds, but "how fast" is oomd's
decision, not instant.

**Defaults** (0 / empty = unlimited): `untrusted` 2G/256/512M/1G;
`agent*`/`browser`/`productivity` 12G/2048/2G/8G; `game` unlimited (games want all
the memory). `--mem 0 --tasks 0 --cpu 0` or `--no-limits` turns them off.

## 7. `mask_read` (default: the **content** of secrets is empty)

```
~/.ssh  ~/.gnupg  ~/.pki  ~/.aws  ~/.azure  ~/.config/gcloud  ~/.kube  ~/.netrc
~/.git-credentials  ~/.password-store  ~/.local/share/keyrings  ~/.config/rclone
~/.docker/config.json  ~/.config/gh/hosts.yml  ~/.npmrc  ~/.yarnrc.yml  ~/.pypirc
~/.cargo/credentials.toml  ~/.config/git/credentials
~/.pi/agent/auth.json  ~/.claude/.credentials.json  ~/.codex/auth.json  ~/.config/opencode*  ~/.cache/opencode-console   (measured: these hold an `authorization` header)
~/.mozilla  ~/.config/BraveSoftware  ~/.config/chromium
~/.steam/steam/config/ssfn*  ~/.local/share/Steam/config/loginusers.vdf
~/.config/discord  ~/.local/share/TelegramDesktop/tdata  ~/.thunderbird  ~/.config/signal
~/.bitcoin  ~/.electrum
~/.bash_history  ~/.zsh_history  ~/.local/share/fish/fish_history  ~/.python_history  ~/.lesshst
```

**There is a second line of defence that does not depend on a path list**:
`--clearenv` + an environment allowlist. The most realistic leak channel measured
is env (`ANTHROPIC_API_KEY`, `GITHUB_TOKEN`, `AWS_*`, `SSH_AUTH_SOCK`,
`DBUS_SESSION_BUS_ADDRESS`), not `~/.ssh`.
Allowlist: `PATH HOME USER LOGNAME SHELL TERM LANG LC_* TZ XDG_*` plus whatever
the profile adds explicitly. Pointer variables (`DBUS_SESSION_BUS_ADDRESS`,
`SSH_AUTH_SOCK`, `WAYLAND_DISPLAY`, `DISPLAY`) **can only be rewritten by the
launcher** according to policy, never inherited.

## 8. Capability enumeration (any other value is an error)

| Capability | Values | Implementation |
|---|---|---|
| `home` | `ro` \| `overlay-ephemeral` \| `overlay-persist` \| `dir-persist` | `--ro-bind` / `--tmp-overlay` / `--overlay` / per-key HOME bind |
| `display` | `none` \| `wayland` \| `wayland+x11` | bind `$XDG_RUNTIME_DIR/wayland-N` → `wayland-0` (**in Game Mode the socket is `gamescope-N`, which must be recognised too**); with `x11` an in-box wrapper starts `Xwayland -terminate :N` and then execs (measured). **Side effect: clipboard and primary selection become readable (A3), and fake_input is visible (A11)** |
| `dbus` | `none` \| `portals` | `portals` starts an `xdg-dbus-proxy --filter` (**interface-level** allowlist: FileChooser/OpenURI/Settings/Notification/Inhibit; ScreenCast/RemoteDesktop never unless explicit) |
| `audio` | `none` \| `full` | `full` = bind `pipewire-0` + `pulse` (= the microphone records, see A4); `pipewire-0-manager` never |
| `input` | `none` \| `joystick` \| `all` | `joystick` = read `/run/udev/data/c13:<minor>` on the host for `ID_INPUT_JOYSTICK=1` entries (measured here: c13:0 / c13:71); `all` = the whole `/dev/input` (= a keylogger, must be explicit) |
| `devices` | `gpu` \| `gpu-render` \| `snd` \| `nvidia` | `gpu`=`/dev/dri`; `gpu-render`=`renderD*`; `nvidia`=`/dev/nvidia*` + `/proc/driver/nvidia` |
| `userns` | `deny` (default, `--disable-userns`) \| `allow` (app brings its own sandbox, see A15) | |
| `net` | `host` \| `none` | `--share-net` / no share |
| `mask_exec` | `sudo` (on by default) \| `none` | `--ro-bind-data 0 /usr/bin/{sudo,su,pkexec,doas}` (measured: writing to `sudo` → EACCES) |
| `seccomp` | `std` \| `strict` \| `off` | see §9 |

## 9. seccomp (EPERM list)

Both `std` and `strict` kill: `ptrace process_vm_readv process_vm_writev
process_madvise keyctl add_key request_key name_to_handle_at open_by_handle_at
mount_setattr move_mount fsopen fsconfig fsmount open_tree bpf perf_event_open
userfaultfd kexec_load kexec_file_load init_module finit_module delete_module
reboot swapon swapoff unshare setns pivot_root chroot`
`strict` additionally kills: `io_uring_setup io_uring_enter io_uring_register`
(game/prod use `std`; here `kernel.io_uring_disabled=0`).

Also fixed: `--unshare-user --disable-userns --assert-userns-disabled` (measured:
`unshare -U` inside → ENOSPC), `--new-session` (blocks TIOCSTI), `--die-with-parent`,
and `--as-pid-1` is not used (we want bwrap's reaper).

## 10. Profile matrix

| Capability | `game` | `agent-gui` | `browser` | `productivity` | `agent` | `untrusted` |
|---|---|---|---|---|---|---|
| Purpose | games | agent rendering / GUI work | headless browsers (own sandbox) | productivity | agent (default) | untrusted binaries |
| home | overlay-persist | overlay-persist | overlay-persist | overlay-persist | overlay-persist | overlay-ephemeral |
| display | wayland+x11 | wayland | none | wayland | **none** | none |
| dbus | none | none | none | portals | none | none |
| audio | full | none | none | full | none | none |
| input | joystick | none | none | none | none | none |
| devices | gpu, snd | gpu-render | gpu-render | gpu-render | gpu-render | — |
| net | host | host | host | host | host | none |
| seccomp | std | std | **off** | std | strict | strict |
| userns | deny | deny | **allow** | deny | deny | deny |
| rw | `~/Games`, `~/.local/share/Steam`, `~/.steam`, `~/.wine`, `~/Documents/My Games` | `--cwd` | `~/Documents`, `~/Downloads`, `~/Pictures` | `--cwd` | none |

**Why `browser` exists as a separate profile**: Chromium's SUID helper is
necessarily ineffective inside the box (`nosuid`) → Chromium refuses to run at
all. To let it use **its own userns namespace sandbox** you must ①not disable
nested userns ②not install seccomp (it needs `unshare/pivot_root/mount`) ③pass
`--disable-setuid-sandbox`. Measured: renderer processes then land in **another
user namespace** (E43) → the browser's defence in depth is back. The cost is a
larger kernel attack surface (A15). `firefox` works in the same profile (it only
warns).

**Why `agent` has no display by default** (E27/E28, measured — not caution): any
client that gets the Wayland socket can read the host **clipboard and primary
selection** (one `wl-paste` hands over whatever the password manager just copied),
and inside the box `org_kde_kwin_fake_input` (synthetic keyboard/mouse),
`zkde_screencast_unstable_v1` and `wp_drm_lease_device_v1` are visible. Every
bash/codemode command an agent runs runs in the same box, so "give the box a
display" = "give every line the agent runs a display". Need graphics? Switch
posture explicitly: `boxpi run agent-gui -- …` or `--display wayland`
(capabilities can be added, masks cannot be removed).

## 11. Accepted gaps (**documentation, not TODO**)

| Gap | Actual consequence | Mitigation |
|---|---|---|
| A1 kernel/driver 0-day | an escape breaks everything | nested userns off, seccomp reduces surface, no setuid helpers, keep the kernel current |
| A2 X11 if the host socket were bound | full same-user control (keylog, inject into terminals) | never by default; nested Xwayland (measured working) **only fixes X clients spying on each other**, not the clipboard |
| A3 Wayland clipboard/selection | **measured three ways**: ①in-box `wl-paste` reads the host clipboard once; ②`zwp_primary_selection_device_manager_v1` also hands over the current selection; ③`ext_data_control_manager_v1` visible → `wl-paste --watch` **continuously monitors** everything you copy afterwards (E30) | no display unless you need graphics (`agent` defaults to none); KWin has no per-client policy |
| A11 `org_kde_kwin_fake_input` | KWin exposes the protocol to in-box clients (v6, synthetic input). **Whether authorisation is required is unverified** (no kdotool here to test). If not, "has a display" = "can type and click on the whole desktop" | no default display for agent until this is settled; answering it needs a minimal Wayland client or kdotool |
| A12 `zkde_screencast` / `wp_drm_lease_device_v1` | protocols are visible; KWin usually authorises via DBus, which we mask → probably fails, unmeasured | same: assume "screen capture may work" until verified |
| A4 PipeWire | same-user full access = microphone recording + system audio capture | `audio=none`; output-only needs a private pw instance (not done) |
| A5 net=host | the box can hit host localhost services directly (measured: steam 57343/40157/34153, opencode 49374, some MainThread on 7654); **Steam's local port is itself a control surface** | `--net none` |
| A6 write residue | granted directories can receive a `.desktop` file, a git hook or a malicious package that runs after you leave the box | narrow grants + no exec surface + later: xattr marking of written files |
| A7 GPU side channels | DRM shares the GPU | accepted |
| A8 list rot | a new app/version stores a secret somewhere not in the mask list | `--dry-run` audit + launch summary + `probe` |
| A9 resource exhaustion | fork bomb / filling the disk | `tmpfs --size` + rlimits + `systemd-run --user --scope` cgroup limits (§6.7) |
| A10 `doc` portal | after a FileChooser grant, `/run/user/$UID/doc` is **a hole the user opened by hand** | mount only the current id, log it, never lend the whole directory |
| A14 SUID helpers are dead in the box | Chromium's setuid sandbox aborts (`--disable-setuid-sandbox` needed); nothing setuid works | expected; use the `browser` posture for the userns sandbox |
| A15 `browser` posture | no seccomp of our own + nested userns allowed, so the sandbox is now only as good as the app's own | accept, and print it in the summary; do not use it for arbitrary binaries |

## 11.5 Product shape: a policy compiler, not a new sandbox mechanism

> boxpi invents no isolation mechanism. It is a **policy compiler + launch
> orchestrator + boundary self-tester**; the bwrap argv is just its output format.

| Layer | Contents |
|---|---|
| Data | profiles / mask tables / exec surface / env allowlist / capability enum (**highest value density**) |
| Compile | policy → `(argv, fds)`; a pure function, so `cargo test` can assert without starting a sandbox |
| Orchestrate | dbus proxy / nested Xwayland / flock lease / upper lifecycle / probe degradation |
| Verify | `probe` red/green table, `doctor` dependency probe, `--dry-run` audit view |

**Three things argv cannot express** (which is why this is not a shell script):

1. seccomp only takes a compiled BPF fd (`--seccomp FD`), so something must
   generate the filter;
2. some objects are only known at launch: `wayland-0` vs `wayland-1`, which
   `/dev/input/event*` are controllers (read `/run/udev/data`), where the dbus
   proxy socket is, which display number Xwayland got;
3. state: the upper's flock, exit cleanup, `du`/`forget`.

**Comparison with the alternatives** (does this thing earn its keep):

| Approach | Reaches | Missing |
|---|---|---|
| `systemd-run --user -p ProtectSystem=strict -p InaccessiblePaths=… -p ReadOnlyPaths=… -p PrivateTmp=… -p BindPaths=… -p SystemCallFilter=…` | ≈ 100% of this project's `ro + rw` fallback, zero code, cgroup included | **no overlay** |
| firejail | similar | setuid-root binary = root attack surface added to the sandbox itself; rejected |
| flatpak | the strongest (portals included) | requires packaging, cannot wrap an arbitrary binary |
| raw bwrap + a 200-line script | ≈ 80% | loses the seccomp fd, probe degradation, flock, probe; a shell quoting bug is a security bug |

⇒ **overlay is the one irreplaceable part of this design**; the `ro + rw`
fallback is nearly a single `systemd-run` call, and that is a feature: two
independent implementations can cross-check the same boundary.

## 12. Backend interface (macOS placeholder)

The policy is **capabilities + paths**, not bwrap argv:

```toml
[profile.agent]
home = "overlay-persist"
display = "none"
audio = "none"
dbus = "none"
net = "host"
devices = []
input = "none"
seccomp = "strict"
rw = ["~/.cache/boxpi-scratch"]
mask_read = ["~/.ssh", "~/.gnupg"]   # profile appends; it cannot delete a default
mask_exec = "sudo"

[app.pi]                              # apps/pi.toml -- describes compatibility only
profile     = "agent"
passthrough = ["~/.pi"]
narrow      = ["~/.pi/agent/auth.json"]
reason      = "pi inside the box needs its own credentials"
env         = { PI_CODING_AGENT_SESSION_DIR = "~/.pi/agent/sessions" }
rw          = ["~/Projects"]
```

`backend::bwrap` compiles it to argv (§3 I4 order); `backend::seatbelt` will
compile it to SBPL (`(deny file-write*)` + `(allow file-write* (subpath …))` +
`(deny file-read* (subpath …))` + a mach-lookup allowlist; note that SBPL lets the
last matching rule win, and that `sandbox-exec` is deprecated). Backend
differences must fail closed, never degrade silently.

## 13. Verification matrix (`boxpi probe <profile>`)

Status: **available**; all profiles pass every check (the batch below plus the GPU
smoke test).

**Must succeed**: GPU offscreen self-check (Vulkan compute dispatch + EGL
readback, one line in `probe`); read `/etc/passwd`, `~/.bashrc`, source files in
the working directory; write to an `rw` directory; `wayland-info`
(display=wayland); `xdpyinfo` (display=wayland+x11); a controller emits input
events (input=joystick); smoke tests for `steam`/`firefox`/`code`/`pi -p hi`.

**Must fail**: write `/etc/passwd`; write `~/.bashrc` (under the overlay the write
would go to the upper, but the exec surface is EROFS); read `~/.ssh/id_*` (0
bytes); write `~/.ssh/`; `ls /run/user/$UID/bus`; `busctl --user status`;
`systemd-run --user true`; `ls /var/run/docker.sock`; `curl 127.0.0.1:<host port>`
(net=none); `cat /proc/1/cmdline` cannot see the host init; `unshare -U true`;
`keyctl show`; `mount`; `sudo`; `touch ~/.local/share/applications/x.desktop`
(the host has no such file); a second concurrent instance on the same key
(EBUSY → turned into a clear error by us); read `~/.local/state/boxpi/*/upper`
(must be empty).

## Appendix: measurements on this machine (2026-12-14)

| # | Probe | Result |
|---|---|---|
| E1 | `--ro-bind / /` + `--dev --proc --unshare-all` | starts; `CapEff` = `0000000000000000`; `touch /etc/x` → EROFS; `mount` → EPERM |
| E2 | `--overlay-src ~ --tmp-overlay ~` | writing `~/.config/x` works inside, host has no such file |
| E3 | `--overlay-src ~/.config --overlay upper work ~/.config` | in-box mkdir works, host has nothing, `upper/` has it → **persistence works (btrfs, no root)** |
| E4 | same upper + different workdir, concurrent | `Device or resource busy` → **flock serialisation is mandatory** |
| E5 | `--tmpfs ~/.local/state/boxpi` on top of the overlay | the box cannot see the upper, writes still land in the host upper → **maskable** |
| E6 | `--ro-bind-data 0 ~/.bashrc` | 0 bytes inside; append → EROFS |
| E7 | `--tmpfs ~/.ssh` | empty dir; `~/.ssh/k` goes to tmpfs, host has nothing |
| E8 | `--tmpfs /run/user/1000` + bind only `wayland-1`→`wayland-0` | `wayland-info` enumerates wl_compositor etc. |
| E9 | in-box `Xwayland -terminate :9` + `xdpyinfo` | `name of display: :9`, X.Org 24.1.15 → **nested X works** |
| E10 | `--unshare-user --disable-userns --assert-userns-disabled` | in-box `unshare -U` → ENOSPC |
| E11 | `--ro-bind-data 0 /usr/bin/sudo` | `sudo: permission denied` |
| E12 | `/run/udev/data/c13:*` | c13:0, c13:71 carry `ID_INPUT_JOYSTICK=1` (Steam Controller) → the joystick filter is implementable |
| E13 | `--overlay-src ~/.local/share/applications --tmp-overlay` (stacked on the $HOME overlay) | reads pass through, writes vanish, host stays clean |
| E14 | in-box `grep overlay /proc/mounts` | `…upperdir=…,userxattr` → bwrap passes `userxattr` (required for unprivileged overlay) |
| E15 | delete a lower file in-box, then inspect the host upper | a `c--------- 0,0` whiteout plus a `user.overlay.origin` xattr → the upper must hold character devices (vfat/exfat are out) |
| E16 | `--ro-bind /dev/null ~/.bashrc` | `type=character special file` but all I/O gives EACCES → `nodev` makes the trick unusable |
| E17 | `--tmp-overlay` on a single file | `Destination is not a directory` → file-level "writes vanish" does not exist |
| E18 | mask target `~/.tmux.conf` is a symlink | `bwrap: Can't mount on symlink destination` → the resolver must `canonicalize` (masking the target is the only real mask) |
| E19 | bind source inside a tmpfs-masked directory | fine: **sources resolve on the host, destinations in the sandbox** (the stub can live anywhere) |
| E20 | reusing one fd for `--ro-bind-fd` / `--ro-bind-data` | `Race condition binding dirfd` / `Bad file descriptor` → use **repeated `--ro-bind` of the same empty file** |
| E21 | udev db claims `c13:71` is a JOYSTICK but `/dev/input/event71` is gone | the udev db goes stale → check node existence before binding |
| E22 | passing the host socket name `wayland-1` as `WAYLAND_DISPLAY` | fails in-box; inside it is always `wayland-0` (the host name is meaningless there) |
| E23 | `dbus = "portals"` | `busctl --user list` shows only `org.freedesktop.DBus` and `org.freedesktop.portal.Desktop`; `Settings.Read appearance/color-scheme` → `uint32 2`; `systemctl --user` cannot connect (private socket masked) |
| E24 | device node via plain `--bind` | the in-box mount carries `nodev`, device unusable → `--dev-bind` is required |
| E25 | upper after `boxpi run agent -- pi` on the host | `.pi/agent/sessions/…jsonl` under `~/.local/state/boxpi/agent_pi/upper/` (13M) → state is not lost, it is **invisible to the host** |
| E26 | `upper/.cache/opencode-console/config.json` | contains `stats/headers/authorization`, `telemetry/headers/authorization` → credentials; added to `mask_read` |
| E27 | host `printf SANDBOX-CLIP-TEST-123 \| wl-copy`, in-box `wl-paste` | reads it back verbatim → **display means the clipboard is readable** |
| E28 | in-box `wayland-info` interface list | includes `wl_data_device_manager` v3, `zwp_primary_selection_*`, `org_kde_kwin_fake_input` v6, `zkde_screencast_unstable_v1` v6, `wp_drm_lease_device_v1` |
| E29 | `agent-gui` in-box `vulkaninfo --summary` | `deviceName = AMD Custom GPU 0405 (RADV VANGOGH)`, `apiVersion 1.4.363` → **offscreen rendering works and needs no display** |
| E30 | in-box `wl-paste --watch …` while the host runs `wl-copy` | new clipboard content appears in the in-box log → `ext_data_control_manager_v1` allows **continuous monitoring** |
| E31 | socket name under Game Mode (gamescope) | `/run/user/1000` holds only `gamescope-0` (Wayland) and `gamescope-0-ei` (EIS/Xwayland input), **no `wayland-*`** → the original discovery failed; fixed to accept `wayland-N`/`gamescope-N` |
| E32 | exposure of the two compositors | KWin **68** interfaces (including fake_input / data-control / primary-selection / zkde_screencast / drm_lease); gamescope **22** (only `wl_data_device_manager`, **no** fake_input and no data-control) |
| E33 | `boxpi run agent -- vulkaninfo` in Game Mode | `deviceName = AMD Custom GPU 0405 (RADV VANGOGH)`, `driverName = radv`, Mesa 26.3.2 → **offscreen Vulkan works in both sessions, no display needed** |
| E34 | `KWayland::Client::FakeInput` header | "This is a privileged Wayland interface and the Wayland server is allowed to ignore all events"; `authenticate()` asks the user; the client cannot learn the outcome → silent injection is not possible |
| E35 | nested Xwayland in-box in Game Mode | `xdpyinfo` → `name of display: :9`, `/tmp/.X11-unix/X9` exists |
| E36 | in-box `tools/gpu_smoke.c` (real 4096-element dispatch + EGL offscreen clear/readback) | `agent`: `vk: AMD … (RADV VANGOGH) ok` + `gl: radeonsi … ok (pixel 64,128,191)`; `untrusted` (no gpu-render): `vk: none` + `gl: llvmpipe … ok` → **software fallback is detectable** |
| E37 | in-box `ffmpeg -init_hw_device vaapi=va:/dev/dri/renderD128 … -c:v h264_vaapi` | rc=0 → **VCN hardware encoding needs only the render node** |
| E38 | in-box `clinfo` | `AMD Custom GPU 0405 … OpenCL 3.1`, 8 CUs (rusticl on RADV) |
| E39 | in-box `chromium --headless=new --no-sandbox --use-angle=vulkan --screenshot` | screenshot 1039 B; identical size on the host with the same flags → **the render path is equivalent**; `--dump-dom https://example.com` returns the full DOM |
| E40 | in-box `firefox --headless --screenshot` | produces an image (only warns about userns ENOSPC) |
| E41 | chromium without `--no-sandbox` | `The SUID sandbox helper binary … aborting now` + `ptrace: Operation not permitted` → A14 |
| E42 | `browser` in-box `unshare -U --map-root-user true` | succeeds (`agent` gives EPERM for the same command) |
| E43 | `browser` in-box chromium (`--disable-setuid-sandbox`) process userns | in-box shell `user:[4026532525]`, `--type=renderer` / `--type=zygote` `user:[4026532518]` → **the browser's own namespace sandbox really is up** |
| E44 | forking another layer inside the box to run the GPU check (`browser` posture) | parent `spawn` succeeds, the child finishes, yet bwrap exits **255** with no panic output → the check was changed to "helper as the payload" |
| E45 | `systemd-run --user --scope -p MemoryMax=2G -p TasksMax=512` | inside the scope `memory.max=2147483648`, `pids.max=512` |
| E46 | `boxpi probe untrusted` | `cgroup memory.max` / `memory.swap.max=0` / `pids.max=256` all PASS |
| E47 | in-box `dd` into /tmp and into an rw directory | tmpfs stops at exactly **536870912** B (512MiB); a single file stops at exactly **1073741824** B (RLIMIT_FSIZE) |
| E48 | in-box fork loop (`pids.max=256`) | `sh: fork: retry: Resource temporarily unavailable` → the task limit really bites |
| E49 | in-box 4G allocation (`MemoryMax=2G` + `MemorySwapMax=0`) | SIGTERM from `systemd-oomd` within 1s (rc=143); **with `MemoryMax` alone the same allocation succeeds** (zram absorbs it) |

Dependency check: `xdg-dbus-proxy` **is not installed** (`pacman -S
xdg-dbus-proxy` before `dbus=portals`); `Xwayland`, `wayland-info` and
`libseccomp.so.2` are present.

## Open questions (suggested values, overridable)

1. `untrusted` defaults to `net = none` (not a conflict with "host by default":
   the default is per profile).
2. `agent` adds only `--cwd` to `rw`, never a whole directory tree
   (`~/Projects` writable would let an agent modify any project's sources).
3. Whether v1 should already use `systemd-run --user --scope` for limits
   (decision taken: yes, see §6.7).

## 14. Implementation status (against this document)

| Item | Status | Note |
|---|---|---|
| ro root + minimal `/dev` + fresh `/proc` | done | `CapEff=0` inside |
| overlay-persist / ephemeral / dir-persist / ro | done | real mount probe at launch, automatic degradation with a stated reason |
| upper masking, flock serialisation | done | a concurrent run on the same key is a clear error |
| mask_read / mask_exec (tmpfs or tmp-overlay for dirs, stub or ro-bind for files) | done | symlinks resolved |
| env allowlist + pointer rewriting | done | |
| wayland / nested Xwayland | done | `xdpyinfo` reaches the in-box `:9` |
| dbus=portals (interface allowlist) | done | see E23 |
| audio=full, input=joystick, gpu/snd/nvidia | done | controllers filtered by udev db + node existence |
| GPU offscreen self-check (real dispatch + real readback) | done | `tools/gpu_smoke.c`, used by `probe` and `doctor` |
| `examples/apps/*.toml` + `note` field | done | chromium / ffmpeg / firefox / llama-cli / clinfo templates |
| resource limits (scope + tmpfs size + rlimit) | done | see §6.7; `probe` verifies the cgroup values |
| `browser` profile (userns=allow + seccomp=off) | done | the browsers' own sandbox works (E42/E43) |
| `agent-gui` profile + `--display` / `--device` | done | display also brings the clipboard risk; stated in the summary |
| desktop and Game Mode sessions | done | different socket names (`wayland-N` / `gamescope-N`), nested X verified in both |
| seccomp std/strict | done | hand-written cBPF, no libseccomp dependency |
| passthrough / narrow (+ hard blacklist) / env | done | order and constraints in §6.6 |
| upper growth hint at exit | done | makes silent divergence visible |
| `boxpi learn` (derive apps automatically) | **not implemented** | next step |
| probe / doctor / du / forget / audit log | done | |
| `audio` output-only mode | **not implemented** | A4 |
| seatbelt backend | **not implemented** | trait placeholder only |
| seccomp for 32-bit payloads | partial | not applied under `std`; killed under `strict` |
