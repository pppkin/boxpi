# boxpi

**bubblewrap（Linux）与 Seatbelt（macOS）沙盒的 policy 编译器、启动器与边界自测器。**

输入一个 profile 文件，输出一条后端命令行 —— Linux 上是 `bwrap`，macOS 上是
`sandbox-exec` —— 外加 shell 脚本做不到的那些事：编译好的 seccomp 过滤器（Linux）、
启动时才存在的对象（wayland socket 名、手柄节点、dbus 代理 socket）、每个 app 的
overlay 租约，以及一套能在你机器上重新证明边界的探针。

[English](README.md) | 中文

## 背景

跑一个下载来的二进制、一个 AI agent、一个游戏 mod、一段构建脚本，等于把你的 SSH 密钥、
session bus、剪贴板和 dotfiles 一起交出去。容器要求你先把程序打包好；手写的 bwrap
包装脚本只能照顾一个程序，然后就烂在那里。

boxpi 不发明隔离机制：Linux 上隔离由 bubblewrap 负责，macOS 上由
`sandbox-exec` / Seatbelt 负责。boxpi 把"这个程序能读什么、能写什么、能连什么"
变成一份可 review 的数据文件，并让其中每一条断言都可验证。

边界本身（威胁模型、掩蔽清单、已接受缺口）在
[docs/boundary.zh.md](docs/boundary.zh.md)。代码是它的实现；两者冲突时以文档为准。

## 目标

- **宿主文件系统永不被写**，除非走显式 `rw` 授权。
- **机密在盒内不可读或为空内容**，绝不会被继承 —— Linux 上被掩蔽的 `~/.ssh`
  是一个可读的空目录；macOS 没有 overlayfs，Seatbelt 改为以 EPERM 拒绝读取（boundary.md §6.5）。
- **能力枚举式授予**：没有 session bus、没有容器 socket、没有 `sudo`、没有 `uinput`，
  没有嵌套 user namespace —— 除非 profile 明确给了。
- **fail closed**：配置里的未知键、命令行上的未知选项、互相冲突的规则，都是硬错误而不是警告。
- **可以证明**：`boxpi probe` 打印红绿表，而不是让你相信摘要。

## 理念

三条轴，三个不同的默认值：

| 轴 | 默认 | 理由 |
|---|---|---|
| 读 | 全开（`/` 与 `$HOME` 可读） | 读错文件是浪费时间，不会毁掉一台机器 |
| 写 | 只进 overlay upper 或显式 `rw` | "禁止写什么"是无穷集合，"允许写什么"是有限集合 |
| IPC / 设备 | 枚举式授予，未枚举即不存在 | 横向控制（dbus、systemd、X11、podman）才是真正的攻击面 |

所以命令行只能**增加**能力，永远不能放宽掩蔽。没有 `--no-mask-ssh`。解封意味着改 profile
文件，也就意味着它会出现在 diff 里。

## 它给你什么

| 轴 | 默认 |
|---|---|
| 读 | 全部可读，减去机密清单 |
| 写 | 进 overlay upper 或 `rw` 授权；宿主 `$HOME` 不被触碰 |
| 机密 | `~/.ssh`、`~/.gnupg`、`~/.aws` … 在 Linux 盒内**内容为空**；macOS Seatbelt 没有清空原语，改为读取 EPERM |
| 执行面 | rc 文件 / autostart / systemd user unit 可读，写入失败或消失 |
| IPC | 无 session dbus、无 docker/podman socket、无 `sudo`/`pkexec`、无 `uinput` |
| 内核面 | 新 pid/ipc/net/uts/user ns、`CapEff=0`、关嵌套 userns、seccomp 砍掉 `ptrace`/`keyctl`/`mount`/`open_by_handle_at` |
| 环境变量 | `--clearenv` + 白名单；`*_TOKEN` / `*_API_KEY` / `SSH_AUTH_SOCK` 一律不继承 |

## 用法

```bash
boxpi run agent  -- ./some-untrusted-binary      # 关进盒子，状态按 key 持久化
boxpi run game   -- steam
boxpi run agent  --dry-run -- ./game            # 只打印摘要与 bwrap argv
boxpi learn agent -- ./some-app                 # 从本次运行推导 apps/<app>.toml 建议
boxpi probe agent                               # 边界自测（红绿表）
boxpi doctor                                    # 依赖与能力探测
boxpi du                                        # 每个 persist key 的体积
boxpi forget game:steam                         # 丢掉某个 key 的状态
```

profiles：`game` / `agent-gui` / `browser` / `productivity` / `agent` / `untrusted`。
完整选项见 `boxpi --help`。

几个容易踩的点：

```bash
# 不需要 display 的 GPU 计算：agent 档默认已给 /dev/dri/renderD*
boxpi run agent -- ./inference --ngl 99

# 要画窗口？那同时把宿主剪贴板交出去了（A3，已实测）。
boxpi run agent-gui -- cargo run

# 想让 pi 的运行时状态与宿主共享，同时宿主配置/扩展保持只读
boxpi run agent --app pi -- pi
```

`boxpi probe <profile>` 会把沙盒跑两遍：一遍跑边界检查批处理，一遍把 GPU 自检 helper
当作 payload。GPU 检查不是 `vulkaninfo` —— 它真的提交一个 4096 元素的 compute shader
并校验结果，再建 EGL surfaceless 的 GL context、清屏、读回一个像素（macOS 上则编译
Metal kernel、dispatch 并离屏渲染读回）。macOS 还会额外跑 AppKit 窗口 + 自己视图 PNG
截图 helper：display profile 必须连上 WindowServer 并产出 PNG，`display = "none"`
必须 fail closed。这样"GPU 悄悄掉回 llvmpipe"或"display 悄悄没了"才会被抓出来，而不
是被发出去。Linux 侧的边界批处理还会验证已应用的 rlimit（`CORE=0`/`FSIZE`/
`NOFILE`/`CPU`）、`ro` 宿主视图（可读宿主内容，写入不进宿主）、`cache=shared` 写回宿主 /
`cache=private` 不落宿主，以及 `narrow` 加固后的拒绝规则。

## 配置

```
~/.config/boxpi/profiles/<name>.toml          整档覆盖内置 profile
~/.config/boxpi/apps/<key>.toml               兼容性补丁（只能追加）
~/.local/state/boxpi/<key>/{upper,work,home}  每个 persist key 的 overlay 状态
~/.local/state/boxpi/log/<ts>-<key>.json      审计日志（保留最近 200 条）
```

`apps/<program>.toml` 是**兼容性补丁，不是 profile**：

| 字段 | 含义 |
|---|---|
| `profile` | 可选；表示"这份补丁是按那个姿态 review 的"，不一致就拒跑 |
| `passthrough` | 真实绑定宿主目录（可写），排在掩蔽**之前** |
| `ro` | 只读宿主视图：读宿主内容，写入永远落不到宿主（Linux tmp-overlay / macOS symlink + deny） |
| `rw` | 普通可写授权（数据目录）。嵌套的 `ro`/`rw` 按路径深度排序，更具体的那条生效 |
| `devices` | 追加设备（只能加） |
| `env` | 追加环境变量（字面量，展开 `~/`，不继承宿主） |
| `narrow` + `reason` | app 作用域解封默认机密掩蔽：必须是已存在的、确实被掩蔽的普通文件，必须写理由，身份/凭据目录树永不可解封 |
| `mach` / `mach_prefixes` | 仅 macOS：app 作用域追加 mach-lookup 授权（精确 global name，或以 `.` 结尾的前缀）。剪贴板 / 钥匙串（`securityd`）/ TCC / window server 是硬黑名单，覆盖它们的点前缀也会被拒；授权在启动摘要打印，SBPL 里硬拒绝规则仍排在最后 |

```toml
# ~/.config/boxpi/apps/pi.toml
profile     = "agent"
ro          = ["~/.pi", "~/.pi/agent/extensions", "~/.pi/agent/settings.json", "~/.pi/agent/AGENTS.md"]
rw          = ["~/.pi/agent", "~/Projects"]     # 运行时状态；ro 子路径仍受保护
narrow      = ["~/.pi/agent/auth.json"]        # 只对这个 app 生效
reason      = "盒内 pi 需要自己的凭据才能起模型"
```

`passthrough` 是状态共享，不是安全特性：宿主与盒内写同一个目录。对 pi 这类工具优先用
`ro` + 更窄的 `rw` 子目录：宿主的扩展、设置和 `AGENTS.md` 保持只读，只共享会话/缓存。
对不信任的程序应该用 overlay，而不是 passthrough。

profile 还可以设 `cache = "private" | "shared"`（默认 `private`）。`shared` 会把已存在的
包管理器缓存目录（`~/.cache/pip`、`~/.cache/uv`、`~/.cache/node-gyp`、
`~/.npm/_cacache`、`~/.cargo/registry`、`~/.cargo/git`、`~/.bun/install/cache`、
Homebrew/pnpm 缓存等）以宿主持久可写方式共享（macOS 私有 HOME 里也会建立符号链接）；
`mask_read` 仍然压过共享缓存。`agent` 与
`agent-gui` 用 `shared`；`browser`、`productivity`、`game`、`untrusted` 保持
`private`。

另外注意 `home = "overlay-persist"` 意味着写入落在 `~/.local/state/boxpi/<key>/upper`，
宿主看不到。`boxpi run` 退出时会报告数量与主要落点；要改回真实目录就用 `--passthrough`
（共享整个目录）或 `narrow`（解封单个文件）。

## 推导 app 补丁（`boxpi learn`）

`boxpi learn <profile> [run options] -- <command...>` 用**未放宽的现有策略**跑一次命令，
打印建议的 `~/.config/boxpi/apps/<program>.toml` 补丁供人 review：

- **macOS**：从统一日志（`log stream`）读取 Seatbelt `deny` 报告，只保留 payload
  进程组的记录再分类：`$HOME` 内被拒的写入给出 `rw` 建议（最近的已存在目录，绝不建议
  `$HOME` 本身）；执行面/掩蔽路径的写入列为“掩蔽压过授权”；非硬机密文件的读取拒绝列为
  `narrow` 候选（硬机密只列出、永不可解封）；具体 `mach-lookup` 名字给出 `mach = [...]`
  建议（硬拒服务和 `mach-register` 仍留在 profile-level 桶）；`apps/*.toml` 不能表达的项
  （`network-*`，以及 `file-ioctl` 这类终端 raw mode 的后端缺口）单独列出。还会在运行前后
  快照私有 HOME，报告新出现且与宿主已有路径同名的阴影条目——例如扩展在盒内私有创建
  `~/.local/share/opencode-console`，而宿主存在带登录凭据的同名目录。
- **Linux**：没有 Seatbelt 那样的拒绝日志；`learn` 从现有 upper 增量报告落进 overlay
  upper（宿主不可见）的写入。
- `learn` 永不修改 profile 或 app 文件，也永不为了观察而放宽沙盒：它观察的就是你本来要跑的
  那次运行。需要干净初始状态时用 `--ephemeral` 或新的 `--name`。
- 局限：存活短于 ~25ms PID 采样间隔的孙进程产生的拒绝可能漏掉；既没产生拒绝也没在私有
  HOME 留下新条目的“缺失宿主路径”对 learn 不可见。

## 资源上限

| 层 | 平台 | 兜住 | 怎么设 |
|---|---|---|---|
| `systemd-run --user --scope`：`MemoryMax` / `MemorySwapMax=0` / `TasksMax` / `CPUQuota` | Linux | 内存、fork bomb、CPU | profile 的 `mem_max`/`tasks_max`/`cpu_quota`，或 `--mem/--tasks/--cpu` |
| bwrap `--size` 作用于 `/tmp`、`/var/tmp` | Linux | 临时目录被写满 | profile 的 `tmpfs_size` |
| `RLIMIT_FSIZE` / `RLIMIT_CORE=0` / `RLIMIT_NOFILE` / `RLIMIT_CPU` | 双端 | 单个巨型文件、core dump、fd 耗尽、单进程 CPU 时间 | profile 的 `fsize`/`nofile`/`cpu_time` |
| `RLIMIT_NPROC`（当前用户进程基线 + `tasks_max`） | macOS | fork/进程爆炸 | profile 的 `tasks_max` |
| 父进程 500ms 采样 watchdog 盯 RSS 与私有 tmp / ephemeral HOME | macOS | 内存与私有临时目录增长（无 cgroup/配额） | profile 的 `mem_max`/`tmpfs_size` |

默认值：`untrusted` 2G/256 tasks/512M tmp/1G fsize，另加
`cpu_time=600`/`nofile=1024`；`agent*` / `browser` / `productivity`
12G/2048/2G/8G；`game` 不限。`MemorySwapMax=0` 是必须的：本机开着 zram，只设
`MemoryMax` 时 4G 申请能成功。终止不是即时的 —— 取决于 `systemd-oomd`
（SIGTERM → 143）还是内核 OOM killer（SIGKILL → 137）。

## 依赖

Linux：`bwrap`（bubblewrap）、非特权 user namespace（建议内核 ≥ 6.10，这样才能关掉
嵌套 userns）、可选 `xdg-dbus-proxy`（`dbus = "portals"`）与 `Xwayland`
（`display = "wayland+x11"`）。

macOS：系统自带的 `/usr/bin/sandbox-exec`（Seatbelt）与 `/usr/bin/env`。
macOS 没有 overlayfs、mount/pid/net namespace、seccomp、Wayland/X11 或 systemd cgroup，
所以 `home = "overlay-persist"` 映射为 `dir-persist`，对被掩蔽/执行面路径的写入以
EPERM 失败而不是"写消失"，资源限制是 rlimit 加 500ms 采样的 RSS/私有 tmp watchdog。
`devices` 的 GPU 授权映射为 IOKit + Metal 着色器编译服务（compute/离屏渲染不需要
display）；`display != none` 映射为 WindowServer 连接加 LaunchServices/AppKit 启动
服务（`browser` 档即使 headless 也会拿到这些服务），但 pasteboard/securityd 仍拒绝，
全局截屏仍由 TCC Screen Recording 管控。Firefox 内层沙盒因 Seatbelt 禁止嵌套
sandbox-init 而通过 `MOZ_DISABLE_*` 关闭（A16）。每条映射都会打印在启动摘要里并由
`boxpi probe` 重新验证。

`boxpi doctor` 会把依赖标成 ok / MISSING（Linux 专属能力在 macOS 上标 INFO）。

## 开发

```bash
cargo build
cargo test                 # policy 解析 + seatbelt profile 结构（Linux 另含 seccomp）
./target/debug/boxpi doctor
./target/debug/boxpi probe agent
```

```
src/policy.rs          profile / 掩蔽表 / 解析（数据层）
src/backend/bwrap.rs   Spec -> argv（挂载顺序 = boundary.md I4）        [Linux]
src/backend/seatbelt.rs Spec -> SBPL profile + sandbox-exec argv          [macOS]
src/seccomp.rs         手写 cBPF，无 libseccomp 依赖                      [Linux]
src/portals.rs         xdg-dbus-proxy 接口级白名单
src/probe.rs           边界自测（宿主半 + 盒内半）
src/learn.rs           deny-trace 分类器 + app 补丁建议（`boxpi learn`）
src/state.rs           overlay 租约(flock) / du / forget / 审计日志
src/envs.rs            环境变量白名单
src/doctor.rs          依赖与能力探测
```

## 现状与缺口

- `seatbelt`（macOS）后端已实现（`sandbox-exec -p` SBPL）。macOS 没有
  overlayfs：`overlay-persist` 映射为 `dir-persist`，`overlay-ephemeral` 映射为
  启动时清空的全新私有 HOME；真实 `$HOME` 永不变可写。被掩蔽路径读取以 EPERM 失败
  （不是空内容），执行面写入以 EPERM 失败；Wayland/X11/dbus-portals/seccomp/userns
  是 Linux 专属，在 macOS 上不授予任何能力（各自打印说明）。容器 socket 在文件层与
  Unix socket 网络层都被拒绝。资源限制使用 NPROC/CPU/FSIZE/NOFILE/CORE rlimit 加
  采样的 RSS/私有 tmp watchdog；`cpu_quota` 仍只在 Linux 生效。非 ephemeral 运行可写
  每用户 Darwin 临时目录（Foundation 工具忽略 TMPDIR）；`overlay-ephemeral` 永远拿不到
  这个宿主写授权。
- `dbus = "portals"` 放行 FileChooser/OpenURI/Settings/Notification/Inhibit/
  ProxyResolver/Request。ScreenCast、RemoteDesktop、InputCapture、Location、
  Camera 永不放行。
- X11 只以盒内嵌套 Xwayland 的形式存在；它解决 X 客户端互相监听，不解决剪贴板。
- `audio = "full"` 包含麦克风；仅输出模式未实现。
- `std` 档的 seccomp 不覆盖 32 位（multilib）载荷，`strict` 档直接杀。
- `boxpi learn` 可从一次运行推导 `apps/*.toml` 授权建议：macOS 读取统一日志里的
  Seatbelt 拒绝并快照私有 HOME；Linux 报告 overlay upper 写入（无拒绝日志）。它只打印
  建议供人 review，永不写文件、永不放宽策略。
- macOS 私有 HOME 下，`$HOME` 内的显式 `passthrough`/`ro`/`rw`/`narrow` 授权
  （包括 profile `cache = "shared"` 的包缓存）会 symlink 进私有 HOME，使
  `$HOME/.pi` 保持 Linux 语义；已存在的容器本地条目会改名为
  `<name>.boxpi-local` 而非删除。`ro` symlink 读宿主内容但写入永远落不到宿主。
- macOS GPU/display 已端到端实测：Metal compute + 离屏渲染（受 `devices` GPU 授权
  控制，`untrusted` 无设备）、display profile 可开 AppKit 窗口并渲染自己视图 PNG、
  `display = "none"` 对 WindowServer fail closed。即使有 display，pasteboard 仍不可达；
  全局桌面截图（`screencapture`）仍需 TCC Screen Recording，boxpi 永不代授。
  LaunchServices/AppKit 启动服务授予非 `untrusted` 的 display profile 与 `browser`
  档（含 headless 浏览器；接受缺口 A16：盒内代码可以请宿主打开应用；不信任程序请留在
  `untrusted`）。Firefox 内层沙盒通过 `MOZ_DISABLE_*` 关闭，因为 Seatbelt 禁止嵌套
  sandbox-init。`browser` 档的 Firefox headless 截图与 GUI 进程存活已实测。
- macOS 没有 cgroup/内存配额：`mem_max` 与 `tmpfs_size` 由 500ms 采样父进程 watchdog
  执行（进程树 RSS、私有 tmp / ephemeral HOME），`tasks_max` 映射为高于当前用户进程
  基线的 per-UID `RLIMIT_NPROC`，`cpu_time` 映射为 `RLIMIT_CPU`，`fsize`/`nofile`/
  `core` rlimit 生效。没有总磁盘配额；`cpu_quota` 仅 systemd 支持并在启动时打印 note。
  `net = "host"` 下可达宿主 localhost 服务（与 Linux 的 A5 相同）；跑不信任程序用
  `net = "none"`。
