# 环境与使用指南

boxpi 为每一条工作流准备一个家：命名环境把安全姿态与工具所需的路径/能力打包在一起，并在会话之间持久化。本文介绍环境模型、配置字段、实用配方、资源限制与平台说明；安全边界本身（威胁模型、掩蔽表、已接受缺口）见 [boundary.zh.md](boundary.zh.md)。

## 三层结构

| 层 | 文件 | 作用 |
|---|---|---|
| Profile | 内置或 `profiles/<name>.toml` | 安全姿态：HOME 模型、显示、设备、网络、资源限制 |
| Environment | `envs/<name>.toml` | 长期工作区：必填 `profile` + 追加式授权；persist key `<profile>:<name>` |
| App patch | `apps/<program>.toml` | 可选按程序补丁，由 `boxpi run` 套用 |

`boxpi enter <name>` 把环境编译一次，然后在生成的沙盒里启动 shell（或指定命令）。默认启动登录 shell（`$SHELL -l`），保留你的 alias、prompt 与 shell 配置；需要干净 shell 时加 `--no-rc`（`zsh -f`、`bash --norc`、`fish --no-config`）不加载宿主 rc。所有子进程共享同一个 HOME、授权集合与环境变量。打开 shell 期间环境持有 per-key flock 租约，同一环境的第二次进入会明确报错；多开 shell 请用 boxpi 外的 tmux。

环境刻意不绑定单个项目目录：`enter` 绝不自动把当前目录加入 `rw`（cwd）；工作区要显式写入 `rw = ["~/projects"]`，或用 `--rw PATH` / `--ro PATH` 追加，一次性需求用 `--cwd-rw`。

如果 `<profile>` 与 `<name>` 组合正好等于旧的 `agent:<program>` key（例如 `agent:pi`），已有状态会被直接复用。`boxpi du` 列出每个 key 的体积，`boxpi forget <key>` 删除某一个 key 的状态。

## 配方

### 开发环境

先为工作区建策略，只加入真正用到的工具状态，然后验证并进入：

```bash
boxpi create agent --name dev --rw '~/projects'
boxpi probe dev
boxpi enter dev
```

一个 pi + MCP 工作区的最小文件：

```toml
# ~/.config/boxpi/envs/dev.toml
profile = "agent"
rw = ["~/projects", "~/.pi/agent", "~/.local/share/opencode-console"]
ro = ["~/.pi", "~/.config/mcpgw", "~/.config/iosbuild", "~/.agents"]
narrow = ["~/.pi/agent/auth.json"]
reason = "pi 的自身凭据在这个环境内属于自访问"
```

macOS 的 iOS/Cloudflare 工具链需要共享宿主状态与对应服务（可先用 `--from-app pi` 复制旧补丁再改）：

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

从已有补丁迁移：

```bash
boxpi create agent --name pi --from-app pi --rw '~/projects'
boxpi enter pi
```

`create --from-app` 复制追加式授权；若旧补丁的 `profile` 与所选 profile 不一致会拒绝。进入环境后不再叠加 `apps/*.toml` 补丁；环境文件就是可审阅的策略本身。

#### 工具备注

- **macOS 上的 cf CLI**：OAuth 解密密钥默认放在 macOS Keychain，而 boxpi 硬拒绝 Keychain（`securityd` 永不可授权）。在环境内登录一次，走明文文件回退：`cf auth login --no-use-keyring --no-browser`（设备流会打印一个在宿主浏览器打开的链接）。之后凭据保存在该环境私有 HOME 的 `~/Library/Preferences/cloudflare`（权限 0600）。
- **wrangler**：macOS 上宿主状态在 `~/Library/Preferences/.wrangler`；给它 `rw` 共享登录与 token 刷新。
- **mcpgw / iosbuild**：客户端回环工具，配置目录给 `ro`（`~/.config/mcpgw`、`~/.config/iosbuild`）；`agent` 档默认 `net = "host"`。
- **专用 git push 密钥**：见下面[专用 git push 密钥](#专用-git-push-密钥)；绝不要授权 `~/.ssh`。
- **其他密钥/凭据**：`narrow` 只能解封一个具体的非身份文件（如 pi 的 `auth.json`），不能是目录，也永不能是 `~/.ssh`、Keychain 或浏览器存储。

### 专用 git push 密钥

绝不要授权 `~/.ssh`、`~/.gitconfig` 或 `SSH_AUTH_SOCK`。把 per-repo deploy key 放在独立目录，以只读方式挂进环境：

```bash
install -d -m 700 ~/.config/boxpi-agent/ssh
ssh-keygen -t ed25519 -N '' -C 'boxpi deploy key' \
  -f ~/.config/boxpi-agent/ssh/deploy_key
chmod 600 ~/.config/boxpi-agent/ssh/deploy_key
cat ~/.config/boxpi-agent/ssh/deploy_key.pub
```

把公钥贴到目标仓库 **Settings → Deploy keys** 并勾选 **Allow write access**（仓库级 deploy key，不是账号 key）。在环境里给该目录 `ro`，并用 `env` 让 git 自动使用它：

```toml
ro = ["~/.config/boxpi-agent/ssh"]
env = { GIT_SSH_COMMAND = 'ssh -i "$HOME/.config/boxpi-agent/ssh/deploy_key" -o IdentitiesOnly=yes -F /dev/null -o StrictHostKeyChecking=accept-new' }
```

`$HOME` 在沙盒内展开为环境的私有 HOME，只读授权在该处显示为同名 symlink。`-F /dev/null` 忽略宿主 ssh 配置，`IdentitiesOnly=yes` 只提供这把密钥，`accept-new` 把宿主 host key 记进环境私有 `known_hosts`。环境内所有 `git` 都会自动使用该密钥；remote 必须是 SSH 地址（`git@github.com:OWNER/REPO.git`）。进入环境后可用 `git ls-remote git@github.com:OWNER/REPO.git` 验证。

临时换用同一只读目录下的另一把密钥：

```bash
boxpi enter <env> -- \
  env GIT_SSH_COMMAND='ssh -i "$HOME/.config/boxpi-agent/ssh/other_key" -o IdentitiesOnly=yes -F /dev/null -o StrictHostKeyChecking=accept-new' \
  git ls-remote git@github.com:OWNER/REPO.git
```

环境里的 `GIT_SSH_COMMAND` 优先于 `core.sshCommand`；若要用 `git -c` 指定，先为这条命令移除环境变量：

```bash
boxpi enter <env> -- \
  env -u GIT_SSH_COMMAND git -c core.sshCommand='ssh -i "$HOME/.config/boxpi-agent/ssh/other_key" -o IdentitiesOnly=yes -F /dev/null -o StrictHostKeyChecking=accept-new' \
  ls-remote git@github.com:OWNER/REPO.git
```

### 游戏环境

```bash
boxpi create game --name play
boxpi enter play -- steam
# 或直接跑某个二进制：
boxpi enter play -- ~/Games/SomeGame
```

`game` profile 已提供显示（`wayland+x11`）、完整音频、GPU、手柄输入，以及可写的 `~/Games`、`~/.steam`、`~/.local/share/Steam`、`~/.wine`、`~/.config/unity3d`、`~/Documents/My Games`。需要额外的 mod/存档路径时显式追加：

```bash
boxpi create game --name play --rw '~/Games/Mods' --rw '~/Games/Saves'
boxpi enter play
```

macOS 上同一姿态映射为 Seatbelt：IOKit/GPU Metal 设备访问、display profile 的 WindowServer/AppKit 启动服务，以及用 rlimit/采样 watchdog 代替 systemd 的资源限制。

### 临时运行与学习

`boxpi run <profile> [options] -- <command...>` 用于一次性运行：persist key 默认 `<profile>:<program>`，app patch 默认 `apps/<program>.toml`；`agent`/`agent-gui` 仅在这个模式下自动把当前目录加入 `rw`（`--ephemeral` 得到一次性状态）。

```bash
boxpi run agent -- ./some-untrusted-binary
boxpi run game  -- steam
boxpi run agent-gui -- cargo run
boxpi learn agent -- ./some-app
```

`boxpi learn` 在不变的策略下运行一次命令，并打印建议的 `apps/<program>.toml` 供人工审阅（见下）。

## 环境文件字段

```toml
profile = "agent"          # 必填；选择安全姿态
rw = ["~/projects"]        # 普通可写宿主授权
ro = ["~/.pi"]             # 只读宿主视图
passthrough = []           # 真实可写宿主绑定，排在掩蔽之前
narrow = ["~/.pi/agent/auth.json"]
reason = "为什么这个 narrow 目标必须可读"
devices = ["gpu-render"]
mask_read = []             # 只能追加掩蔽，不能移除默认项
env = { GIT_SSH_COMMAND = "ssh -F /dev/null" }  # 字面量环境变量
mach = []                  # macOS mach-lookup 全局服务名（白名单）
mach_prefixes = []         # macOS 以 `.` 结尾的前缀
pty = true                 # 追加：允许分配 pty + 盒内私有目录的 unix socket 出站（tmux 等终端复用器）
note = "启动摘要里打印的备注"
```

环境与 app 补丁走完全相同的 `resolve()` 校验：

- 未知键与格式错误都是硬错误（`deny_unknown_fields`）。
- `rw`/`ro`/`passthrough` 拒绝 `/`、`$HOME`、`$HOME` 的祖先，以及共享系统/临时根（`/tmp`、`/var/tmp`、`/var/folders`、`/dev`、`/proc`、`/run`、`/sys`、`/private/tmp`、`/private/var/tmp`、`/private/var/folders`）。
- 嵌套 `ro`/`rw` 按路径深度排序，更具体的那条生效；同一路径同时出现两者会被拒绝；路径不能既被掩蔽又 `rw`。
- `narrow` 必须指向一个已存在、确实被掩蔽的普通文件，并填写 `reason`；不能解封机密/身份目录树（`~/.ssh`、`~/.gnupg`、`~/.aws`、Keychain、浏览器配置、`id_*`、`*.pem`、`*.key`……），不能是目录；它只移除 `mask_read` 条目，执行面保持只读。
- `mach`/`mach_prefixes` 只能追加；剪贴板、`securityd`/Keychain、TCC 与 window-server 服务是代码级硬黑名单，任何文件、CLI 选项或 app 补丁都无法授权。
- `env` 是字面量（绝不从宿主继承）；值以 `~/` 开头会展开为宿主家目录，其他值原样传入；宿主 env 白名单会丢弃 `*_TOKEN`、`*_API_KEY`、`SSH_AUTH_SOCK` 与会话总线等变量。
- `pty` 默认关闭，显式声明后才生效：macOS 上开放 `/dev/ptmx` 与从设备 `/dev/ttysNNN` 的写/ioctl，并把 `TMUX_TMPDIR` 指到盒内私有 tmp；同时放行盒内私有 HOME/TMPDIR/XDG_RUNTIME_DIR 下的 unix socket 出站连接（宿主 tmux/docker socket 仍被拒）。代价是宿主同用户的 `/dev/ttys*` 设备共享同一路径空间；不声明则 tmux 会报 `Operation not permitted`。

### 状态、HOME 与文件系统授权

```
~/.config/boxpi/envs/<name>.toml              命名环境
~/.config/boxpi/apps/<program>.toml           按程序兼容补丁
~/.config/boxpi/profiles/<name>.toml          整档覆盖内置 profile
~/.local/state/boxpi/<key>/{upper,work,home}  每个 persist key 的状态
~/.local/state/boxpi/log/<ts>-<key>.json      审计日志（保留最近 200 条）
```

- **Linux**：`home = "overlay-persist"` 把写入放进按 key 隔离的 `~/.local/state/boxpi/<key>/upper`，除非显式授权，宿主文件不被触碰。`boxpi run` 退出时会报告新增文件数量与顶层目录；`--passthrough`（共享整个目录）与 `narrow`（解封单个文件）是显式选择。
- **macOS**：Seatbelt 没有 overlayfs，所以 `overlay-persist` 映射为持久私有 HOME（`dir-persist`，位于 `.../<key>/home`），未授权的宿主路径写入以 EPERM 失败。显式 `ro`/`rw`/`passthrough`/`narrow`/共享缓存宿主路径会以同名相对路径 symlink 进私有 HOME（`$HOME/.pi -> /Users/x/.pi`）；已有的容器本地同名条目会改名为 `<name>.boxpi-local`，绝不删除。
- **机密**：`~/.ssh`、`~/.gnupg`、`~/.aws`、`~/.kube`、Keychain、浏览器配置、agent auth 文件等默认被掩蔽（Linux 为空内容，macOS 为 EPERM）。`narrow` 只能解封非身份文件；完整清单见 [boundary.zh.md](boundary.zh.md) §6.6。
- **共享包缓存**：`cache = "shared"` 的 profile 会把已有包缓存（`~/.cache/pip`、`~/.cache/uv`、`~/.cache/node-gyp`、`~/.npm/_cacache`、`~/.npm/_npx`、`~/.cargo/registry`、`~/.cargo/git`、`~/.bun/install/cache`、Homebrew/pnpm 缓存等）作为宿主可写共享视图；`mask_read` 仍优先于共享缓存。`agent` 与 `agent-gui` 用 `shared`；`game`、`browser`、`productivity`、`untrusted` 保持 private。
- **盒内边界清单**：每次启动都会把实际生效的策略（profile、rw/passthrough/ro/narrow/shared caches、mask、限制与 notes）写进一个只读文件，并在盒内通过 `$BOXPI_BOUNDARY` 暴露其路径（macOS `.../<key>/run/boxpi-boundary.txt`，Linux `/run/user/<uid>/boxpi-boundary.txt`）。盒内进程应先读它，不要靠试写摸边界：被拒绝（macOS EPERM、Linux EROFS / 写入消失）是策略而非故障。`boxpi probe` 必须在宿主机运行，盒内调用会直接拒绝并指向该清单。
- **`passthrough` vs `ro`**：`passthrough` 是真实可写宿主绑定，适合必须共享的状态；除非双方必须无锁并发写，优先用 `ro` + 更窄的 `rw` 子目录。
- **`boxpi run` 选项**：`--name K`（persist key）、`--app NAME`（补丁）、`--ephemeral`（全新状态）、`--home`、`--net`、`--display`、`--userns`、`--mem`、`--tasks`、`--cpu`、`--cpu-time`、`--no-limits`、`--device`、`--rw`、`--passthrough`、`--ro`、`--rw-cwd`、`--dry-run`、`--no-log`、`--quiet`。

### 学习 app patch

`boxpi learn <profile> [run options] -- <command...>` 在不变的策略下运行一次，并打印建议的 `apps/<program>.toml` 供人工审阅：

- **macOS**：从统一日志（`log stream`）读取 Seatbelt 拒绝并按 payload 进程组过滤：home 写入建议成 `rw`（最近的已存在目录），非硬掩蔽读建议成 `narrow` 候选，具体 mach-lookup 名称建议成 `mach`，app 补丁无法表达的（网络、终端 `file-ioctl` 等后端缺口）单独列出；同时比较运行前后私有 HOME 快照，报告遮蔽了宿主已有路径的新条目。
- **Linux**：没有拒绝日志；learn 根据已有 upper diff 报告写入 overlay upper 的路径。
- learn 只观察与打印，绝不编辑 profile/app 文件，也绝不放宽沙盒。

## 资源限制

| 层 | 平台 | 拦截 | 设置 |
|---|---|---|---|
| `systemd-run --user --scope`：`MemoryMax`、`MemorySwapMax=0`、`TasksMax`、`CPUQuota` | Linux | 内存、fork 炸弹、CPU | profile `mem_max`/`tasks_max`/`cpu_quota`；`--mem/--tasks/--cpu` |
| bwrap 在 `/tmp`、`/var/tmp` 上的 `--size` | Linux | 临时目录膨胀 | profile `tmpfs_size` |
| `RLIMIT_FSIZE`、`RLIMIT_CORE=0`、`RLIMIT_NOFILE`、`RLIMIT_CPU` | 双平台 | 超大文件、core dump、fd 耗尽、单进程 CPU 时间 | profile `fsize`/`nofile`/`cpu_time` |
| `RLIMIT_NPROC`（per-UID 基线 + `tasks_max`） | macOS | fork/进程爆炸 | profile `tasks_max` |
| 500ms 采样的父进程 watchdog（RSS 与私有 tmp / ephemeral HOME） | macOS | 内存与私有 tmp 增长 | profile `mem_max`/`tmpfs_size` |

默认值：`untrusted` 2G / 256 tasks / 512M tmp / 1G fsize，另有 `cpu_time = 600`、`nofile = 1024`；`agent*`、`browser`、`productivity` 为 12G / 2048 / 2G / 8G；`game` 不设限。`MemorySwapMax=0` 在启用 zram 的宿主上很重要：只有 `MemoryMax` 时大分配会溢出到 swap。终止由 `systemd-oomd`（SIGTERM，143）或内核 OOM killer（SIGKILL，137）完成。

## 依赖与平台说明

**Linux**：`bwrap`（bubblewrap）、非特权 user namespace（建议内核 ≥ 6.10，以便关闭嵌套 userns）；`dbus = "portals"` 需要 `xdg-dbus-proxy`，`display = "wayland+x11"` 需要 `Xwayland`。

**macOS**：系统自带 `/usr/bin/sandbox-exec`（Seatbelt）与 `/usr/bin/env`。macOS 没有 overlayfs、mount/pid/net namespace、seccomp、Wayland/X11 和 systemd cgroup：`overlay-persist` 映射为 `dir-persist`；掩蔽/执行面写入以 EPERM 失败而非消失；限制由 rlimit + 采样 watchdog 实现；`dbus = "portals"`、`cpu_quota`、userns 与 Wayland 能力不授予任何东西（会打印 note）。GPU 授权映射为 IOKit + Metal 着色器编译服务访问（无需 display 即可做 compute/离屏渲染）；display profile 映射为 WindowServer + LaunchServices/AppKit 启动服务，粘贴板/securityd/TCC 仍被拒绝，录屏仍受 TCC 管控。Seatbelt 禁止嵌套 sandbox-init，因此 Firefox 内层沙盒通过 `MOZ_DISABLE_*` 关闭（A16）。所有映射都会打印启动 note，并由 `boxpi probe` 覆盖。

`boxpi doctor` 标注每项依赖 ok / MISSING（macOS 上 Linux 专属能力显示 INFO）。

## 开发

```bash
cargo build
cargo test                 # policy + 后端 profile 形状（Linux 上含 seccomp）
./target/debug/boxpi doctor
./target/debug/boxpi probe agent
```

```
src/policy.rs          profile / 环境 / 掩蔽表 / 解析
src/backend/bwrap.rs   Spec -> argv（挂载顺序 = boundary.md I4）        [Linux]
src/backend/seatbelt.rs Spec -> SBPL profile + sandbox-exec argv          [macOS]
src/seccomp.rs         手写 cBPF，无 libseccomp 依赖                     [Linux]
src/portals.rs         xdg-dbus-proxy 接口白名单
src/probe.rs           边界自测（宿主半边 + 盒内半边）
src/learn.rs           拒绝日志分类 + app patch 建议
src/state.rs           租约（flock）/ du / forget / 审计日志
src/envs.rs            环境变量白名单
src/doctor.rs          依赖与能力探测
```

## 状态与缺口

`seatbelt` 后端已实现（`sandbox-exec -p` SBPL）。完整威胁模型、已接受缺口（A1–A16）与实测证据见 [boundary.zh.md](boundary.zh.md)。简而言之：X11 只以嵌套 Xwayland 存在；`audio = "full"` 包含麦克风；`std` 下 32 位载荷不受 seccomp 过滤器覆盖（`strict` 下直接杀）；没有总磁盘配额；macOS 上 `cpu_quota` 仅 Linux 支持；`net = "host"` 可达宿主 localhost 服务（不可信程序请用 `net = "none"`）。
