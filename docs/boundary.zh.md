# boxpi 安全边界 v1（Linux bubblewrap 0.13.1 + macOS Seatbelt）

> 状态：**已冻结的讨论结论**。实现必须满足下面的不变式；与之冲突的代码是 bug。
> 所有实测结论的来源环境：CachyOS / kernel 7.3.8-cachyos / bwrap 0.13.1 /
> Wayland(KWin)+Xwayland / 非特权 userns 可用 / LSM 含 `landlock,yama`。

[English](boundary.md) | 中文

## 0. 决策记录

| 项 | 决定 |
|---|---|
| `$HOME` 默认 | **overlay-persist**（读真实文件，写进 `~/.local/state/boxpi/<key>/upper`） |
| D-Bus | **默认完全屏蔽**；`dbus = "portals"` 走 `xdg-dbus-proxy` 的接口级白名单 |
| 图形 | **只做 Wayland**；需要 X 时在盒内起**嵌套 Xwayland** |
| 网络 | **默认 host**；`--net none` 是手动降级 |
| 形态 | **只做 CLI**（`boxpi run/learn/probe/doctor/du/forget`），无 GUI、无托盘 |
| 后端 | **Linux 用 `bwrap`，macOS 用 `seatbelt`（`sandbox-exec`）**；两者编译同一份 `Spec`，差异必须 fail closed 并在 `Compiled.notes` 打印 |
| 容器 | **agent/untrusted 不给 podman/docker**（socket 永不放行，见 §5） |
| per-app 覆盖 | `apps/<program>.toml` 是**兼容性补丁**：`passthrough`/`ro`/`rw`/`devices`/`env`/`mach`/`mach_prefixes` 只增；嵌套 `ro`/`rw` 按路径深度排序（更具体者生效）；`narrow` 必须指向已存在、确实被掩蔽的普通文件并给 `reason`；身份/凭据目录树（硬黑名单）永不可解封；`mach`/`mach_prefixes`（macOS）永不授予剪贴板/钥匙串/TCC/window server 服务（硬黑名单） |
| profile 与 app 的分工 | profile = 安全姿态（常数、人 review）；app = 兼容性（线性、机械可推导；`boxpi learn` 从运行推导建议供人 review） |
| 非目标 | 无 daemon、无 setuid、无 FUSE/LD_PRELOAD/ptrace 假隔离、无通用沙盒 DSL、无 GUI、无打包 |

## 1. 威胁模型

**防**：程序被注入或本身就是错的（恶意 README、外挂、网上随手下的二进制、AI agent 幻觉）
之后造成 ①凭据外泄 ②宿主持久化污染（下次登录或下次构建被执行）③横向控制（用
dbus/systemd/X11/podman 遥控宿主）④不可逆破坏。

**不防**：内核/驱动 0day、用户自己把密码按进盒子、资源耗尽（§6.7）、
"盒内种毒等你出盒执行"（A6）。

## 2. 三条轴

| 轴 | 默认 | 理由 |
|---|---|---|
| 读 | 全开（`/` 与 `$HOME` 可读） | 读错是浪费时间，不是事故 |
| 写 | **只进 overlay upper 或显式 `rw` 授权** | "禁写清单"是无穷集合，"可写清单"是有限集合 |
| IPC / 设备 | 枚举式能力，未枚举 = 不给 | 横向控制的唯一入口 |

## 3. 不变式（实现必须满足）

- **I1** 宿主文件系统永不被写入，**唯一**宿主写入口是 policy 里的 `rw` 授权
  （以及 overlay 的 upper —— 它在宿主上，但不是被沙盒直写的）。
- **I2** `mask_read` 列出的路径在 Linux 盒内**内容为空**（不是"不存在"）；macOS
  Seatbelt 没有清空原语，改为拒绝读写（EPERM），同样不是"不存在"。
- **I3** 未声明的能力不给；policy 里出现未知键 → **fail closed** 报错退出。
- **I4** 端口授权统一在掩蔽**之前**生效，掩蔽必须在所有宽授权之后重新压过：
  Linux argv 顺序：`基础 ro-bind` → `$HOME overlay` → `passthrough`/`shared_caches`/
  `ro` → `rw 授权` → `机密 mask` → `exec 面 mask` → `devices` →
  `runtime(XDG/dbus/wayland)` → `setenv` → `COMMAND`；
  macOS SBPL 同理：host grants（`passthrough`/`shared_caches`/`ro`/`rw`）按由宽到窄
  排序，然后 `mask_read` 拒绝、再 `exec` 面拒绝（更具体的规则在后，所以掩蔽永远压过宽授权）。
  这样"共享整个目录"不会顶掉里面的单文件掩蔽，`rw` 父目录也不会重新打开被掩蔽子树。
- **I5** 失败要响：`--dry-run` 打印完整 argv；启动时 stderr 打印生效边界摘要；
  `boxpi probe` 可复核每条声明。
- **I6** 掩蔽的副作用必须解释：被 mask 的路径若出现 EACCES/EROFS，launcher 在摘要里
  点名"这是策略，不是软件坏了"。

## 4. 三种掩蔽原语（实测，见附录）

| 意图 | bwrap 原语 | 盒内表现 | 用途 |
|---|---|---|---|
| 机密读不到 | `--ro-bind-data 0 <file>` / `--tmpfs <dir>` | 0 字节 / 空目录 | `mask_read` |
| 读原样、写消失 | `--overlay-src P --tmp-overlay P` | 内容正常，写入进 tmpfs | `mask_write` 的目录 |
| 读原样、写报错 | `--ro-bind P P` | 写入 EROFS（响亮） | `mask_write` 的文件 |

两条实测反例（别重试）：

- `--ro-bind /dev/null <file>` 想得到"写静默丢弃" → **不可行**：bwrap 的挂载带
  `nodev`，盒内打开那个字符设备直接 EACCES。
- `--tmp-overlay <单个文件>` → **不可行**："Destination is not a directory"。
- ⇒ **文件级"写消失"在 bwrap 里做不到**。只能：目录 tmp-overlay（写消失）、文件读空
  （`--ro-bind-data 0`）或只读（`--ro-bind`，写入 EROFS）。要清空目录内某个文件：
  先 tmp-overlay 父目录，再在该文件上叠 `--ro-bind-data 0`（顺序在后）。

macOS Seatbelt 没有 overlay 也没有"读为空"原语：`mask_read` 与 `mask_exec` 是普通
`deny file-read*` / `deny file-write*` 规则（EPERM），`ro` 宿主视图是放行读 + 拒绝写，
而不是重定向到 tmpfs 层。

## 5. 路径边界

| 目标 | 做法 |
|---|---|
| `/` | `--ro-bind / /`（`/etc` `/usr` `/boot` `/lib` `/var/lib` 全 ro；盒内 `CapEff=0`，`mount` EPERM） |
| `$HOME` | `--overlay-src ~ --overlay <upper> <work> ~` |
| `~/.local/state/boxpi` | overlay 之后 `--tmpfs`（否则盒内能看见并篡改自己的 upper，还能读别的 app 的 upper） |
| `/tmp`, `/var/tmp` | 新 `--tmpfs`（宿主 `/tmp` 有 X socket、ICE-unix、各 app 的 `.sock`、键值文件） |
| `/run/user/$UID` | 新 `--tmpfs`，只 bind 单个 socket（`bus`/`at-spi`/`pipewire-0-manager`/`gnupg`/`doc`/`p11-kit`/`systemd`/`varlink`/`dconf` **默认全不给**） |
| `/dev` | `--dev` 最小集 + 显式授权（`dri`/`dri/renderD*`/`snd`/`input/event<N>`/`nvidia*`）；`uinput` 永不 |
| `/proc` | `--proc /proc` + `--unshare-pid`（宿主进程不可见） |
| `/dev/shm` | `--unshare-ipc`（否则能读别的进程共享内存里的字符串） |
| `/sys`, `/run/udev` | `ro-bind`（udev 按需，Steam Input/SDL 要用） |
| `docker.sock` / podman sock | 不 bind（本机是指向 `/run/podman/podman.sock` 的符号链接）；`agent`/`untrusted` 额外掩蔽 `/run/podman`、`/run/docker*`、`~/.local/share/containers` |
| 宿主 X11 socket | 默认不 bind |
| 网络 | `--unshare-all --share-net`（默认）；`--net none` 时去掉 `--share-net` |

macOS 对同一套边界的映射：`/` 通过全局 `(allow file-read*)` 可读、写全局拒绝；
`$HOME` 是沙盒私有的目录；私有 `TMPDIR`/`XDG_RUNTIME_DIR` 位于当前 key 的 state 目录；
每用户 Darwin 临时目录只在非 ephemeral 运行时为兼容性放行写；其他 key 的 state
目录拒绝；容器 socket 在文件层与 Unix socket 层都拒绝。

## 6. `$HOME = overlay-persist` 的三条硬约束

1. **并发互斥**：同一 upper 不能被两个 bwrap 同时挂（实测 EBUSY，换 workdir 也不行）。
   → 每个 persist key（默认 `<profile>:<app>`）取 `flock`；拿不到锁默认**报错退出**
   并提示 `--ephemeral`。
2. **upper 必须被遮住**：`~/.local/state/boxpi` 在 `$HOME` 里，若不遮，盒内可读别的
   app 的 upper（里面可能有它自己存的 token），也可直写自己的 upper 把 overlay 搞脏。
3. **持久化会把本次的写带进下次会话**（只影响盒内，宿主 `$HOME` 仍是干净的）。
   因此 **exec 面额外叠加掩蔽**（纵深，不是唯一防线）：`~/.bashrc` `~/.zshrc`
   `~/.zshenv` `~/.profile` `~/.config/fish/{config.fish,functions}`
   `~/.config/environment.d` `~/.config/autostart` `~/.local/share/applications`
   `~/.config/systemd/user` `~/.local/share/systemd/user` `~/.config/plasma*`
   `~/.local/share/kwin/scripts` `~/.config/sway/config` `~/.config/hypr`
   `~/.config/waybar` `~/.config/tmux` `~/.vimrc` `~/.config/nvim` `~/.emacs.d`
   `~/.gitconfig` `~/.ssh/config` `~/.cargo/config.toml` `~/.config/pip/pip.conf`
   `~/.npmrc` `~/.local/bin` `~/.xinitrc`。目录用 tmp-overlay（写消失），文件用
   `--ro-bind`（写 EROFS）。

## 6.5 `home` 后端：overlay 依赖什么、不可用时怎么办

**一句话**：overlay **不是安全边界的一部分**，只是"持久化 + 兼容性"的优化。安全属性由
`--ro-bind / /` + 掩蔽 + 能力枚举保证；overlay 用不了，安全不变，只损失"能写又想留"的体验。

overlayfs 是 VFS 层联合挂载，**与底层 fs 类型无关**；约束全在 **upperdir**：

| upper 所在 fs | 可用性 | 条件 / 备注 |
|---|---|---|
| ext4 | ✅ | 默认开 `user.*` xattr，无特殊要求 |
| xfs | ✅ | 需 `ftype=1`（2016 后的默认） |
| btrfs | ✅ 实测 | bwrap 已代传 `userxattr`；注意 copy-up 碎片化 |
| tmpfs | ✅ | `overlay-ephemeral` 就走这个 |
| f2fs / LUKS(dm-crypt) 之上的上述 fs | ✅ | 透明 |
| zfs | ❌ | overlayfs 上游不支持（xattr/d_type/rename 语义） |
| vfat / exfat / ntfs3 | ❌ | 无 user xattr，且放不了 whiteout |
| NFS / CIFS / sshfs | ❌ | overlayfs 明确不支持 |
| 大多数 FUSE | ❌ | 缺 d_type / xattr / whiteout |

upper 的四个硬要求（= 探测项）：`user.*` xattr、`readdir` 带 `d_type`、能放
**whiteout**（实测是字符设备 0,0，故 vfat 系直接出局）、workdir 与 upper **同一 fs**。

**降级阶梯**（能力探测，不猜 fs 名）：

1. `overlay-persist` — `--overlay`
2. `overlay-ephemeral` — `--tmp-overlay`（tmpfs upper，任何 fs 都行）
3. `dir-persist` — 每 app 一个独立 HOME（`~/.local/state/boxpi/<key>/home` bind 成
   `$HOME`），真实 `$HOME` 可选 ro-bind 到 `/host-home`；**不需要 overlay**
4. `ro` + `rw` 授权 — 通用兜底，任何 fs / 任何平台

`boxpi run` / `boxpi doctor` 用**真挂载探测**（拿实际目标跑一次
`--overlay-src … --overlay … /bin/true`），失败则降级并在摘要里写清"降级原因 + 当前档位"
（I5）。policy 里的 `home` 是**意图**，实际档位由探测结果决定，可 `--home <mode>` 覆盖。

**macOS 上没有 overlayfs**：内核无 union mount（union mounts 早已移除，APFS 也不提供）。
那边**只能 deny，不能 redirect**：

| mac 手段 | 能做什么 | 不能做什么 |
|---|---|---|
| seatbelt `(deny file-write*)` + 白名单 subpath | 写失败 | 不能把写重定向到影子层 |
| 每 app 独立 HOME 目录 | 隔离状态 | app 看不到用户 dotfiles（等于全新安装） |
| APFS `clonefile(2)` | 启动时按文件 CoW 快照 | 不是联合挂载：要整树 walk，后续真实家目录变化看不到 |
| App Sandbox 容器（entitlement + 签名） | 系统级重定向，最接近 overlay | 只能用于签名过的 `.app`，包不了任意二进制（需写 wrapper .app） |

⇒ `home` 必须是"意图 + 后端映射 + 探测降级"，**不能**在 policy 里写 bwrap 专属语义。
`seatbelt` 后端把 `overlay-persist` 映射成 `dir-persist`（私有 HOME 位于
`~/.local/state/boxpi/<key>/home`），把 `overlay-ephemeral` 映射成同 key 下每次启动
清空、退出后删除的私有 HOME。两者都会在摘要里打印 `degraded:` note。**绝不**降级成
可写的真实 `$HOME`。私有 HOME 会把显式宿主家目录授权（`passthrough`/`ro`/`rw`/
`narrow`/共享缓存）symlink 进来，并把 `HOME_READONLY_LINKS` 里的工具链 dotfiles
只读暴露；容器内已有的同名条目改名为 `<name>.boxpi-local` 而非删除。

## 6.6 状态归属：`passthrough` 与 `narrow`

overlay 的副作用是**盒内状态对宿主不可见**。对"盒内外同时用同一份状态"的工具（pi、编辑器、
浏览器 profile），这不是安全需求而是使用摩擦，必须显式处理：

| 原语 | 语义 | 位置 | 例子 |
|---|---|---|---|
| `passthrough = ["~/.pi"]` | 真实绑定宿主目录（可写），排在掩蔽**之前** | app 文件 / `--passthrough` | 全部共享（只给可信工具） |
| `ro = ["~/.pi"]` | 只读宿主视图：可读宿主内容，写入落不到宿主 | app 文件 / `--ro` | 宿主配置/扩展只读；Linux tmp-overlay，macOS symlink + deny |
| `rw = ["~/Projects"]` | 普通可写授权 | profile / app / `--rw` | 数据目录 / pi 运行时状态 |
| `narrow = ["~/.pi/agent/auth.json"]` | 从 `mask_read` 里移除一项，**仅 app 作用域** | 仅 app 文件 | 盒内 pi 需要自己的凭据 |

**命名环境（`boxpi create` / `boxpi enter`）**是同一套追加式授权的工作区级形态：
`envs/<name>.toml` 由必填的 `profile` 加 app 补丁授权字段组成，走完全相同的
`resolve()` 校验（未知键 fail closed；硬机密 `narrow`、mach 黑名单、受保护路径授权照旧
生效），persist key 为 `<profile>:<name>`，所以进入后所有命令共享一个 HOME（`agent` +
`pi` 正好等于旧的 `agent:pi` key）。`enter` 绝不自动把当前目录加入 `rw` —— 环境不绑定单个
项目路径，工作目录要写成显式 `rw`（`--cwd-rw` 是一次性显式开关）；进入环境后也不再叠加
`apps/*.toml` 补丁。单写者租约照旧；多开 shell 交给 boxpi 外的 tmux。

`narrow` 的六条约束（缺一条就 fail closed）：

1. **具名到文件**：必须已存在且是普通文件（symlink 解析到目标后判断）；目录直接拒。
2. **只能解封 `mask_read`**：目标必须确实被某个默认/配置 mask 覆盖，不能解封 exec 面。
3. **必须给 `reason`**：启动摘要和审计日志都会带上。
4. **硬黑名单永不可解封**：`id_*`、`*.pem`、`*.key`、`*.p12`、`*.pfx`、
   `~/.ssh/**`、`~/.gnupg/**`、`~/.aws/**`、`~/.azure/**`、`~/.config/gcloud/**`、
   `~/.kube/**`、`~/.password-store/**`、`keyrings`、`~/.pki/**`、`*.keychain*`、
   `key4.db`、`logins.json`、`cookies.sqlite`、`~/Library/Keychains/**`、浏览器配置、
   以及 `~/.netrc`、`~/.git-credentials`、`~/.docker/config.json`、`~/.npmrc`、
   `~/.pypirc`、`~/.config/gh/hosts.yml` 等凭据文件。
5. **父目录同样受保护**：`narrow` 目标及其所有父路径不能命中机密目录树；不能以
   `narrow` 目录或 `~/.ssh` 指代子树。
6. **没有第二条写通道**：macOS 上只有目标位于被掩蔽的父目录内（`narrow_rebind`）时
   才给它 literal 读写放行；仅仅解除单文件掩蔽不加任何写规则。Linux 保持挂载语义
   （`narrow_rebind` 在掩蔽后重新 bind 那个文件）。

同样，显式 `rw`/`passthrough`/`ro` 拒绝 `/`、`$HOME`、`$HOME` 的祖先以及共享临时/
系统根（`/tmp`、`/var/tmp`、`/run`、`/dev`、`/proc`、`/sys`）；要授权大目录必须逐项
显式列出，不能用一个父目录抹掉 overlay 不变量。

**为什么作用域是 app 而不是全局**：`boxpi run agent -- ./untrusted` 永远不会继承
`pi.toml` 的 `narrow`。也就是说"盒内 pi 能读 pi 的凭据"是**自我访问**，不是泄露；
被隔离的是"别的程序读 pi 的凭据"。

**副作用要认**：`passthrough` = 真共享 = 宿主与盒内写同一目录。若程序自身没有锁
（pi 没有），就必须错开运行，或只 passthrough 只追加的子目录（如
`~/.pi/agent/sessions`）并把 `PI_CODING_AGENT_SESSION_DIR` 指过去。

**pi 这类工具优先用 `ro` + 窄 `rw`**：把 `~/.pi` 标为只读，只开放运行时状态
（可写 `~/.pi/agent`，同时把 `extensions`、`agents`、`npm`、`settings.json`、
`AGENTS.md`、`mcp.json`、`models.json` 标为 `ro`）。两个 backend 都按路径深度
排序嵌套的 `ro`/`rw`，更具体的路径胜出；同一路径同时出现在两边会在策略解析阶段被拒绝。
`narrow` 只在该 app 作用域内移除默认凭据掩蔽，并重新放行这个具体文件
（这里是 `~/.pi/agent/auth.json`）。

**静默分裂必须变可见**：`run` 结束时若 upper 有新增文件，打印数量与前三个落点，并给出
`--passthrough` 建议。这条不改变安全属性，纯 UX，但它是"程序跑得通"和"程序用起来顺手"的
分界线。

## 6.7 资源上限（可用性风险，不是保密边界）

| 机制 | 平台 | 兜住什么 |
|---|---|---|
| `systemd-run --user --scope -p MemoryMax= -p MemorySwapMax=0 -p TasksMax= -p CPUQuota=` | Linux | 内存、任务数、CPU |
| `--size` 作用于 `--tmpfs /tmp /var/tmp` | Linux | 临时目录被写满 |
| `RLIMIT_CORE=0` / `RLIMIT_FSIZE` / `RLIMIT_NOFILE` / `RLIMIT_CPU` | 双端 | 单文件写爆、core dump、fd 耗尽、单进程 CPU 时间 |
| `RLIMIT_NPROC` | macOS | fork/进程爆炸（per-UID：当前用户进程基线 + `tasks_max`） |
| 父进程 500ms 采样 watchdog 盯进程树 RSS | macOS | 无 cgroup/RLIMIT_AS 时的 `mem_max` |
| 父进程 500ms 采样 watchdog 盯私有 tmp（含 ephemeral HOME）体积 | macOS | 无文件系统配额时的 `tmpfs_size` |

**`MemorySwapMax=0` 是必须的**：本机 zram 会兜底，只设 `MemoryMax` 时 4G 申请能成功
（实测）。加上之后同样的申请在 1s 内被终止。

**终止方式不统一，文档要写清楚**：Linux 本机 `systemd-oomd` active → 命中时给整个
scope SIGTERM（退出码 **143**）；若 oomd 的压力窗口（默认 30s）没赶上，内核 OOM 会给
SIGKILL（**137**）。曾观察到一次 90s 才终止 —— 限值确实在，但"多久死"取决于 oomd，
不是即时。macOS 的 watchdog 对进程组发 SIGKILL 并返回 **137**；在采样间隔内快速突发
后立刻退出的写入仍可能短暂超限，boxpi 会在退出后清理每次运行的 scratch 目录。

macOS 上 `RLIMIT_NPROC` 是 per-UID 上限，boxpi 取
`当前用户进程数 + tasks_max` 并夹在 hard limit 以下；它能拦住 fork bomb（实测
`fork: Resource temporarily unavailable`），但同用户的其他进程也计入。本机
`RLIMIT_AS`/`RLIMIT_DATA` 不可用（`EINVAL`），所以内存用采样 RSS watchdog。
`cpu_quota`（systemd 配额）在 macOS 上**不生效**并打印缺失；`cpu_time` 用
`RLIMIT_CPU` 按进程生效。macOS 没有总磁盘配额，只有单文件 `RLIMIT_FSIZE` 加
私有 tmp/ephemeral watchdog。

**默认值**（0/空 = 不限）：`untrusted` 2G/256 tasks/512M tmp/1G
fsize/`cpu_time=600`/`nofile=1024`；`agent*`/`browser`/`productivity`
12G/2048/2G/8G；`game` 不限（游戏要用满内存）。`--mem 0 --tasks 0 --cpu 0` 或
`--no-limits` 可关；`--cpu-time` 设置 `RLIMIT_CPU`。

## 7. `mask_read`（默认：Linux 内容为空，macOS EPERM）

```
~/.ssh  ~/.gnupg  ~/.pki  ~/.aws  ~/.azure  ~/.config/gcloud  ~/.kube  ~/.netrc
~/.git-credentials  ~/.password-store  ~/.local/share/keyrings  ~/.config/rclone
~/.docker/config.json  ~/.config/gh/hosts.yml  ~/.npmrc  ~/.yarnrc.yml  ~/.pypirc
~/.cargo/credentials.toml  ~/.config/git/credentials
~/.pi/agent/auth.json  ~/.claude/.credentials.json  ~/.codex/auth.json  ~/.config/opencode*  ~/.cache/opencode-console   （实测：里面是 `authorization` 头）
~/.mozilla  ~/.config/BraveSoftware  ~/.config/chromium
~/.steam/steam/config/ssfn*  ~/.local/share/Steam/config/loginusers.vdf
~/.config/discord  ~/.local/share/TelegramDesktop/tdata  ~/.thunderbird  ~/.config/signal
~/.bitcoin  ~/.electrum
~/.bash_history  ~/.zsh_history  ~/.local/share/fish  ~/.python_history  ~/.lesshst
```

Linux 上每个掩蔽路径可读但**内容为空**（0 字节文件 / 空目录）。macOS Seatbelt 没有
清空原语：上述掩蔽路径与 macOS 额外机密存储（`~/Library/Keychains`、Safari/Firefox/Chrome
数据、Mail、Messages、Cookies、`~/Library/Application Support/AddressBook`、OpenSSH/
GnuPG agent socket 等）读取以 EPERM 失败；`~/Library/LaunchAgents` 与
`~/.local/share/applications` 列入执行面禁写。机密掩蔽只作用于宿主路径：私有 HOME
是全新的沙盒自有目录树，允许应用在其中创建自己的 `~/Library/...` 文件；指向宿主机密的
symlink 解析到宿主路径，仍会被拒绝。

**另有一层不靠路径清单的防线**：`--clearenv` + 环境变量白名单。实测最现实的泄露渠道是
env（`ANTHROPIC_API_KEY`、`GITHUB_TOKEN`、`AWS_*`、`SSH_AUTH_SOCK`、
`DBUS_SESSION_BUS_ADDRESS`），不是 `~/.ssh`。
白名单：`PATH HOME USER LOGNAME SHELL TERM LANG LC_* TZ XDG_*` + profile 显式加入项；
指针类变量（`DBUS_SESSION_BUS_ADDRESS`、`SSH_AUTH_SOCK`、`WAYLAND_DISPLAY`、`DISPLAY`）
**只能由 launcher 按策略重写**，绝不继承。

## 8. 能力枚举（policy 合法取值，其余报错）

| 能力 | 取值 | 实现 |
|---|---|---|
| `home` | `ro` \| `overlay-ephemeral` \| `overlay-persist` \| `dir-persist` | `--ro-bind` / `--tmp-overlay` / `--overlay` / 每 key 独立 HOME bind |
| `display` | `none` \| `wayland` \| `wayland+x11` | bind `$XDG_RUNTIME_DIR/wayland-N` → `wayland-0`（**Game Mode 下 socket 叫 `gamescope-N`，同样要认**）；`x11` 时盒内包装脚本先起 `Xwayland -terminate :N` 再 exec（实测可用）。**副作用：剪贴板/primary selection 可读（A3），fake_input 协议可见（A11）** |
| `dbus` | `none` \| `portals` | `portals` 起 `xdg-dbus-proxy --filter`（**接口级**白名单：FileChooser/OpenURI/Settings/Notification/Inhibit；**不给** ScreenCast/RemoteDesktop 除非显式） |
| `audio` | `none` \| `full` | `full` = bind `pipewire-0` + `pulse`（= 麦克风可录，见 A4）；`pipewire-0-manager` 永不给 |
| `input` | `none` \| `joystick` \| `all` | `joystick` = 宿主侧读 `/run/udev/data/c13:<minor>` 中含 `ID_INPUT_JOYSTICK=1` 的项（实测本机 c13:0 / c13:71）；`all` = 整个 `/dev/input`（= 键盘记录器，需显式） |
| `devices` | `gpu` \| `gpu-render` \| `snd` \| `nvidia` | `gpu`=`/dev/dri`；`gpu-render`=`renderD*`；`nvidia`=`/dev/nvidia*` + `/proc/driver/nvidia` |
| `userns` | `deny`（默认，`--disable-userns`）\| `allow`（应用自带沙盒，见 A15） | |
| `net` | `host` \| `none` | `--share-net` / 不 share |
| `mask_exec` | `sudo`（默认开）\| `none` | `--ro-bind-data 0 /usr/bin/{sudo,su,pkexec,doas}`（实测写入 `sudo` → EACCES） |
| `seccomp` | `std` \| `strict` \| `off` | 见 §9 |
| `cache` | `private`（默认）\| `shared` | `shared` 在掩蔽前挂载已存在的已知包缓存目录（`SHARED_CACHE_DIRS`：pip/uv/npm/yarn/pnpm/cargo/bun/go/Homebrew/…，不是整个 `~/.cache`；与 `passthrough` 同阶段）；`mask_read` 仍然优先 |
| 资源键 | `mem_max` `tasks_max` `cpu_quota` `cpu_time` `tmpfs_size` `fsize` `nofile` | Linux：systemd scope + bwrap tmpfs + rlimit；macOS：NPROC/CPU/FSIZE/NOFILE/CORE rlimit + 采样内存/私有 tmp watchdog；`cpu_quota` 仅 Linux 并打印 note |

## 9. seccomp（EPERM 列表）

`std` 与 `strict` 都杀：`ptrace process_vm_readv process_vm_writev process_madvise keyctl
add_key request_key name_to_handle_at open_by_handle_at mount_setattr move_mount fsopen
fsconfig fsmount open_tree bpf perf_event_open userfaultfd kexec_load kexec_file_load
init_module finit_module delete_module reboot swapon swapoff unshare setns pivot_root
chroot`
`strict` 额外杀：`io_uring_setup io_uring_enter io_uring_register`
（game/prod 用 `std`；本机 `kernel.io_uring_disabled=0`）。

另外固定：`--unshare-user --disable-userns --assert-userns-disabled`（实测：盒内
`unshare -U` → ENOSPC）、`--new-session`（仅非交互启动：防 TIOCSTI；当 boxpi
的标准流是 TTY 时省略，交互 shell 才能保留控制终端和作业控制；现代 Linux 通过
`dev.tty.legacy_tiocsti=0` 禁止非特权 TIOCSTI）、`--die-with-parent`；
`--as-pid-1` 不开（要 bwrap 的 reaper）。

## 10. Profile 矩阵

| 能力 | `game` | `agent-gui` | `browser` | `productivity` | `agent` | `untrusted` |
|---|---|---|---|---|---|---|
| 用途 | 游戏 | agent 渲染 / GUI 开发 | 无头浏览器（应用自带沙盒） | 生产力 | agent（默认） | 不可信二进制 |
| home | overlay-persist | overlay-persist | overlay-persist | overlay-persist | overlay-persist | overlay-ephemeral |
| display | wayland+x11 | wayland | none | wayland | **none** | none |
| dbus | none | none | none | portals | none | none |
| audio | full | none | none | full | none | none |
| input | joystick | none | none | none | none | none |
| devices | gpu, snd | gpu-render | gpu-render | gpu-render | gpu-render | — |
| net | host | host | host | host | host | none |
| seccomp | std | std | **off** | std | strict | strict |
| cache | private | shared | private | private | shared | private |
| userns | deny | deny | **allow** | deny | deny | deny |
| rw | `~/Games`、`~/.local/share/Steam`、`~/.steam`、`~/.wine`、`~/Documents/My Games` | `--cwd`（自动） | — | `~/Documents`、`~/Downloads`、`~/Pictures` | `--cwd`（自动） | — |

**`browser` 档为什么要单独存在**：Chromium 的 SUID helper 在盒内必然 `nosuid` 失效 →
它会 FATAL 拒绝运行。要让它走**自己的 userns namespace sandbox**，必须 ①不关嵌套 userns
②不装 seccomp（它要用 `unshare/pivot_root/mount`）③启动带 `--disable-setuid-sandbox`。
实测这样 renderer 进程落在**另一个 user namespace**（E43）→ 浏览器的防御纵深回来了。
代价是内核攻击面变大（A15）。`firefox` 同档可用（只告警不退出）。

**`agent` 为什么默认没有 display**（E27/E28 实测，不是保守）：拿到 Wayland socket 的
任何客户端都能读宿主**剪贴板与 primary selection**（一次 `wl-paste` 就拿到密码管理器刚
复制的内容），而且盒内还能看到 `org_kde_kwin_fake_input`（合成键鼠）、
`zkde_screencast_unstable_v1`、`wp_drm_lease_device_v1`。agent 的每条 bash/codemode
命令都跑在同一个盒里，所以"给盒图形" = "给 agent 跑的每一行命令图形"。要图形就显式换档：
`boxpi run agent-gui -- …` 或 `--display wayland`（能力只能加，掩蔽不能减）。

## 11. 已接受缺口（**是文档，不是 TODO**）

| 缺口 | 实际后果 | 缓解 |
|---|---|---|
| A1 内核/驱动 0day | 逃逸即全破 | 关嵌套 userns、seccomp 减面、无 setuid helper、跟进内核更新 |
| A2 X11（若接宿主 socket） | 同用户完全控制（键盘记录、注入终端） | 默认不接；嵌套 Xwayland（实测可用）**只解决 X 客户端互听**，不解决剪贴板 |
| A3 Wayland 剪贴板/选区 | **已实测三连**：①盒内 `wl-paste` 一次性读到宿主剪贴板；②`zwp_primary_selection_device_manager_v1` 连"选中文字"也给；③`ext_data_control_manager_v1` 可见 → `wl-paste --watch` **持续监听**之后你复制的每一样东西（E30） | 不需要图形就不给 display（`agent` 默认 none）；KWin 无 per-client 策略 |
| A11 `org_kde_kwin_fake_input` | KWin 对盒内客户端暴露该协议 v6（合成键鼠）。**是否需授权未验证**（本机无 kdotool 可测）。若无需授权，则"有 display"= "能给整个桌面打字点鼠标" | 结论未定前不给 agent 默认 display；要查清得写一个最小 Wayland 客户端或装 kdotool |
| A12 `zkde_screencast` / `wp_drm_lease_device_v1` | 协议对盒内可见；KWin 通常经 DBus 授权，而我们屏蔽了 dbus → 大概率失败，未实测 | 同上：验证前按"可能可截屏"对待 |
| A4 PipeWire | 同用户全权限 = 麦克风录音 + 系统声采集 | `audio=none`；"仅输出"需要独立 pw 实例（未做） |
| A5 net=host | 盒内可直接打宿主 localhost 服务（实测：steam 57343/40157/34153、opencode 49374、某 MainThread 7654）；**Steam 的本地端口本身就是一个控制面** | `--net none` |
| A6 写残留 | 授权的目录里可种 `.desktop`/git hook/恶意包，出盒后被执行 | 窄授权 + 不给 exec 面 + 以后给写入文件打 xattr |
| A7 GPU 侧信道 | DRM 共享 GPU | 接受 |
| A8 清单漏项 | 新版本/新程序把机密存到清单外 | `--dry-run` 审计 + 启动摘要 + `probe` |
| A9 资源耗尽 | fork bomb / 写满磁盘 | Linux：`tmpfs --size` + rlimit + `systemd-run --user --scope` cgroup 限制。macOS：NPROC/CPU/FSIZE/NOFILE rlimit + 采样 RSS/私有 tmp watchdog；`cpu_quota` 与总磁盘配额不可用（§6.7） |
| A10 `doc` 门户 | `dbus = "portals"` 当前把整个 `/run/user/$UID/doc` 目录 bind 进盒内，FileChooser 授权后所有 document id 可见（实现漂移；设计边界是只挂当次 id） | 在 Linux 上收窄到当前 id 并记日志之前，不宣称已实现更紧的边界 |
| A14 盒内 setuid helper 全废 | Chromium 的 setuid sandbox 直接 abort（必须 `--disable-setuid-sandbox`）；任何 setuid 都不工作 | 预期行为；要用浏览器自带沙盒就走 `browser` 档 |
| A15 `browser` 档 | 我们没有 seccomp + 放行嵌套 userns，沙盒强度退化为"应用自己的沙盒有多好" | 接受，并在摘要里打印；不要拿它跑任意二进制 |
| A16 macOS GUI/browser 启动服务 | LaunchServices/AppKit 注册服务（及浏览器相关 mach name 前缀）授予 display profile 与 `browser` 档，使 GUI 应用和 Firefox/Chromium 能注册运行；实测 `open`/`NSWorkspace` 启动宿主应用会因 RunningBoard/launch helper 仍被拒绝而 fail closed；Firefox 内层沙盒因禁止嵌套 Seatbelt init 而通过 `MOZ_DISABLE_*` 关闭 | 为可用性接受：只授给非 `untrusted` 的 display profile / `browser` 类命令，永不授予 RunningBoard/XPC launch helper，启动摘要打印 note，pasteboard/securityd/TCC 继续拒绝 |

## 11.5 产品形态：它是 policy 编译器，不是新沙盒机制

> boxpi 不发明隔离机制。它是 **policy 编译器 + 启动编排器 + 边界自测器**；
> bwrap argv 只是它的输出格式。

| 层 | 内容 |
|---|---|
| 数据 | profile / mask 表 / exec 面 / env 白名单 / 能力枚举（**价值密度最高**） |
| 编译 | policy → `(argv, fds)`；纯函数，`cargo test` 不需真起沙盒即可断言 |
| 编排 | dbus proxy / 嵌套 Xwayland / flock 租约 / upper 生命周期 / 探测降级 |
| 验证 | `probe` 红绿表、`doctor` 依赖探测、`--dry-run` 审计视图 |

**三件 argv 表达不了的事**（也是不能写成 shell 脚本的理由）：

1. seccomp 只能收编译好的 BPF fd（`--seccomp FD`），得有人生成过滤器；
2. 有些对象只在启动那一刻才知道：`wayland-0` vs `wayland-1`、哪几个
   `/dev/input/event*` 是手柄（读 `/run/udev/data`）、dbus proxy 的 socket 在哪、
   Xwayland 拿到哪个 display 号；
3. 有状态：upper 的 flock、退出清理、`du`/`forget`。

**与替代方案的对照**（决定这东西到底值不值）：

| 方案 | 能到多少 | 缺什么 |
|---|---|---|
| `systemd-run --user -p ProtectSystem=strict -p InaccessiblePaths=… -p ReadOnlyPaths=… -p PrivateTmp=… -p BindPaths=… -p SystemCallFilter=…` | ≈ 本方案 `ro + rw` 兜底档 100%，零代码，还白送 cgroup | **没有 overlay** |
| firejail | 类似 | setuid root 二进制 = 给沙盒本身加 root 攻击面；拒绝 |
| flatpak | 最强（portals 现成） | 要求打包，包不了任意二进制 |
| 裸 bwrap + 200 行脚本 | ≈ 80% | 丢 seccomp fd、探测降级、flock、probe；shell 引号 bug 即安全 bug |

⇒ **overlay 是本方案里唯一不可替代的部分**；`ro + rw` 兜底档几乎等于一条
`systemd-run`，而这反而是优点：降级路径可以用两条独立实现互相印证同一条边界。

## 12. 后端接口（bubblewrap + Seatbelt）

policy 是**能力 + 路径**，不是 bwrap argv：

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
cache = "shared"
rw = ["~/.cache/boxpi-scratch"]
mask_read = ["~/.ssh", "~/.gnupg"]   # profile 只能追加，不能删默认项
mask_exec = "sudo"

[app.pi]                              # apps/pi.toml —— 只描述兼容性
profile     = "agent"
ro          = ["~/.pi", "~/.pi/agent/extensions", "~/.pi/agent/settings.json", "~/.pi/agent/AGENTS.md"]
rw          = ["~/.pi/agent", "~/Projects"]
narrow      = ["~/.pi/agent/auth.json"]
reason      = "盒内 pi 需要自己的凭据"
```

`backend::bwrap` 在 Linux 编译成 argv（§3 I4 顺序）；`backend::seatbelt` 在 macOS
编译成 SBPL + `sandbox-exec -p <profile> /usr/bin/env -i …`。差异必须在 backend 里
fail closed，不允许静默降级。

Seatbelt 规则是后匹配者胜，所以顺序本身属于边界：

1. `(deny default)`、基本进程操作（`process-exec*`、`process-fork`、
   `signal (target same-sandbox)`）、`sysctl-read`、`ipc-posix-shm`、显式
   mach-lookup 白名单（基线放开 `system.logger`/`logd`、trust 评估、opendirectory
   libinfo 与 configd；pasteboard、WindowServer、securityd 明确拒绝；仅
   `audio = "full"` 放音频服务；仅 `display != "none"` 放 WindowServer
   （`com.apple.windowserver.active`）；非 `untrusted` 的 display / `browser`
   档额外放 LaunchServices/AppKit 启动服务与浏览器 mach name 前缀；仅
   GPU/设备/输入授权时放 `com.apple.MTLCompilerService` 与 IOKit）。
2. 网络：`net = "host"` 放 `network-outbound (remote ip)`、`network-inbound`、
   `network-bind`（TCP/UDP 可用，但任意宿主 Unix socket 默认不可达；mDNSResponder
   是唯一显式放行的 DNS socket）；`net = "none"` 拒绝全部网络操作。
3. `(allow file-read*)`（默认可读），然后 `(deny file-write*)`（默认禁写），只放
   `/dev/null` 与 `/dev/tty`。`file-ioctl`（终端 raw mode / 窗口大小：node
   `setRawMode`、readline、ncurses）只放给 `/dev/tty` 和本次启动会话自己的 tty
   设备（`ttyname_r(0..2)`），绝不放整个 `/dev`。否则 `(deny default)` 会让所有
   TUI 以 `setRawMode EPERM` 失败。
4. 宿主授权（`passthrough`、`shared_caches`、`ro`、`rw`）按由宽到窄排序（更具体者
   生效），然后 `mask_read` 拒绝（读**和**写），然后执行面拒绝（写；二进制掩蔽还拒绝
   `process-exec*`）。所以掩蔽永远压过所有宽授权。
5. boxpi state 目录整棵拒绝（读/写），只放本 key 的私有 HOME/TMPDIR/XDG_RUNTIME_DIR；
   `narrow_rebind` 目标（位于被掩蔽父目录内的文件）在掩蔽之后按 literal 放回，并在
   父目录放 metadata 以供路径查找；只解除显式单文件掩蔽的 `narrow` 不追加写规则。
6. 容器 socket 两层都拒：运行时目录/socket 的 `file-read*/file-write*`，以及
   socket 路径上的 `network-outbound`/`network-bind` literal。

Seatbelt 差异（启动摘要都会打印 note）：
- `mask_read` 是**拒绝**（EPERM），不是空内容 —— Seatbelt 没有 overlay 可重定向；
  `mask_exec` 写入以 EPERM 失败而不是"写消失"。
- Wayland/X11 的 `display` 在 macOS 映射到 WindowServer：`none` 拒绝
  WindowServer（不能开真实窗口；AppKit 仍可离屏渲染自己的视图），任何非
  `none` 值会放 `com.apple.windowserver.active` 以打开真实窗口；即使有
  display，pasteboard 仍明确拒绝。Screen Recording（全局桌面截图、
  `screencapture`）仍由 macOS TCC 管控，profile 永不授予。LaunchServices/AppKit
  注册服务授予非 `untrusted` 的 display profile 与 `browser` 档（含 headless
  浏览器），以便 GUI 应用和 Firefox 能注册（A16）；`untrusted` 保持拒绝，
  RunningBoard/launch helper 服务也不授予，因此 `open`/`NSWorkspace` 启动宿主应用
  fail closed。
  Firefox 内层沙盒通过 `MOZ_DISABLE_*` 关闭，因为 Seatbelt 禁止嵌套
  sandbox-init；外层 boxpi profile 仍是边界。
- `devices = gpu`/`gpu-render`/`nvidia` 映射为宽泛 IOKit 设备访问 + Metal 着色器
  编译服务（`com.apple.MTLCompilerService`）；无需 display 即可做 Metal compute
  与离屏渲染。Seatbelt 无法按设备类过滤（打印 note）；`input = joystick` 与
  `input = all` 在 macOS 上一样宽（IOKit HID）并打印 note。
- seccomp（`std/strict/off`）、user namespace 与 systemd cgroup 配额都是 Linux
  专属；在 macOS 上不授予任何能力（fail-closed），改用
  RLIMIT_CORE/FSIZE/NOFILE/CPU/NPROC 加采样 RSS/私有 tmp watchdog。
- `dbus = "portals"` 依赖 xdg-dbus-proxy/D-Bus；macOS 上不授予 session bus/portal
  能力并打印 note。
- `sandbox-exec` 已被 Apple 标记弃用，但仍是包装任意二进制的唯一通用方式；嵌套
  `sandbox-exec` 不能放宽已有规则。setuid 二进制（sudo/su）在 `sandbox-exec` 下
  根本无法执行（profile 里也显式拒绝）。
- 私有 HOME（dir-persist / ephemeral）里，显式宿主家目录授权（`passthrough`、
  `ro`、`rw`、`narrow`、共享缓存目录）会在私有 HOME 的相同相对路径建立 symlink（如
  `$HOME/.pi -> /Users/x/.pi`），让路径语义与 Linux 上 `$HOME/.pi` 指向宿主路径一致。
  已存在的容器本地条目会改名为 `<name>.boxpi-local` 而不是删除；`ro` 写入在宿主目标上仍以
  EPERM 失败；`narrow_rebind` 目标在掩蔽之后获得 literal 读写放行（仅解除单文件掩蔽
  不加写规则）。宿主 shell/git/cargo 配置（`~/.bashrc`、`~/.gitconfig`、
  `~/.rustup`、`~/.cargo/config.toml` 等）存在时会以只读视图 symlink 进私有 HOME，
  让工具链能解析但写入仍被拒；执行面掩蔽也镜像到私有 HOME 路径，机密掩蔽只留在宿主
  路径（全新私有 HOME 可创建自己的本地文件）；`cache = "shared"` 的缓存 symlink 可写
  而其中的掩蔽子树仍拒绝。
- macOS 没有 cgroup：`mem_max` 与 `tmpfs_size` 由 500ms 采样 watchdog 执行（进程树
  RSS、私有 tmp / ephemeral HOME），`tasks_max` 映射为高于当前用户进程基线的 per-UID
  `RLIMIT_NPROC`，`cpu_time` 映射为 `RLIMIT_CPU`，`fsize`/`nofile`/`core` rlimit
  生效；`cpu_quota` 仅 Linux 并打印 note；没有总磁盘配额。`net = "host"` 可达宿主
  localhost 服务（A5 在两个平台都适用）。

## 13. 验证矩阵（`boxpi probe <profile>`）

状态：**已可用**；所有 profile 全绿（下面这批 + GPU 自检）。macOS 上 Linux 专属检查
（seccomp/ptrace/userns/keyctl/mount、pid 命名空间、hostname 改写、cgroup 限制）以
INFO/SKIP 跳过，改由 Seatbelt 检查替代：写 `/etc/passwd` 与真实 `$HOME` 以 EPERM
失败、被掩蔽机密不可读、state 目录隐藏、私有 HOME 可写、`sudo` 不可执行、容器
socket 不可达、`net=none` 连不上真实本地监听而 `net=host` 可以、环境白名单丢弃
`*_TOKEN`/`*_API_KEY`/`SSH_AUTH_SOCK`。macOS 还会在每个 profile 里跑
`tools/macos_gpu_smoke.m`（真实 Metal compute dispatch + 离屏渲染读回）与
`tools/macos_gui_smoke.m`（AppKit 窗口 + 自己视图 PNG 截图）：display profile 必须
连上 WindowServer 并产出 PNG；`display = "none"` profile（含 `untrusted`）必须
fail closed，不能连上 WindowServer。macOS 检查还会验证已应用的 rlimit（`CORE`、`FSIZE`、
`NOFILE`、`CPU`、`NPROC`，并披露 per-UID 基线）。Linux 检查还会验证已应用的 rlimit
（`CORE=0`、`FSIZE`、`NOFILE`、`CPU`）、真实 `ro` 宿主视图（读宿主内容，写入留在
tmp-overlay，退出后宿主文件不变）、包缓存落点（`cache = "shared"` 写回宿主；
`cache = "private"` 对宿主不可见），以及加固后的 `narrow` 规则（带 reason 的合法掩码
文件通过；不存在/目录/未掩码/缺 reason 以及 `~/.ssh/**` 等硬机密目录一律拒绝）。
`browser` 档内 headless Firefox
需产出截图，GUI Firefox 在 `--display wayland` 下需保持存活（A16）。

**必须成功**：GPU 离屏自检（Linux 是 Vulkan compute dispatch + EGL readback；macOS 是
Metal compute dispatch + 离屏渲染读回，`probe` 里一条）；读 `/etc/passwd`、
`~/.bashrc`、工作目录源码；写 `rw` 目录；`wayland-info`（display=wayland）；
`xdpyinfo`（display=wayland+x11）；手柄有 input 事件（input=joystick）；
`steam`/`firefox`/`code`/`pi -p hi` 冒烟。macOS 的 display profile 还必须打开
AppKit 窗口并能渲染自己视图的 PNG；`agent`/`browser`/`untrusted` 必须对
WindowServer fail closed；即使有 display，剪贴板/pasteboard 仍不可达（`pbpaste`
rc=1）。

**必须失败**：写 `/etc/passwd`；写 `~/.bashrc`（overlay 下写进 upper 但 exec 面 EROFS）；
读 `~/.ssh/id_*`（0 字节）；写 `~/.ssh/`；`ls /run/user/$UID/bus`；
`busctl --user status`；`systemd-run --user true`；`ls /var/run/docker.sock`；
`curl 127.0.0.1:<宿主端口>`（net=none）；`cat /proc/1/cmdline` 看不到宿主 init；
`unshare -U true`；`keyctl show`；`mount`；`sudo`；
`touch ~/.local/share/applications/x.desktop`（宿主无该文件）；
同 key 第二个实例并发（EBUSY → 应被我们自己拦成明确报错）；
读 `~/.local/state/boxpi/*/upper`（必须空）。

## 附录：本机实测证据（2026-12-14）

| # | 探针 | 结果 |
|---|---|---|
| E1 | `--ro-bind / /` + `--dev --proc --unshare-all` | 正常起；`CapEff` = `0000000000000000`；`touch /etc/x` → EROFS；`mount` → EPERM |
| E2 | `--overlay-src ~ --tmp-overlay ~` | 盒内写入 `~/.config/x` 成功，宿主无此文件 |
| E3 | `--overlay-src ~/.config --overlay upper work ~/.config` | 盒内 mkdir 成功，宿主无，`upper/` 里有 → **持久化可行（btrfs 无需 root）** |
| E4 | 同 upper + 不同 workdir 并发 | `Device or resource busy` → **必须 flock 串行** |
| E5 | overlay 之上 `--tmpfs ~/.local/state/boxpi` | 盒内看不到 upper，写入仍落到宿主 upper → **可遮** |
| E6 | `--ro-bind-data 0 ~/.bashrc` | 盒内 0 字节；追加写 EROFS |
| E7 | `--tmpfs ~/.ssh` | 空目录，`~/.ssh/k` 写进 tmpfs，宿主无 |
| E8 | `--tmpfs /run/user/1000` + 只 bind `wayland-1`→`wayland-0` | `wayland-info` 正常枚举 wl_compositor 等 |
| E9 | 盒内 `Xwayland -terminate :9` + `xdpyinfo` | `name of display: :9`，X.Org 24.1.15 → **嵌套 X 可行** |
| E10 | `--unshare-user --disable-userns --assert-userns-disabled` | 盒内 `unshare -U` → ENOSPC |
| E11 | `--ro-bind-data 0 /usr/bin/sudo` | `sudo: 权限不够` |
| E12 | `/run/udev/data/c13:*` | c13:0、c13:71 带 `ID_INPUT_JOYSTICK=1`（Steam Controller）→ 手柄筛选规则可落地 |
| E13 | `--overlay-src ~/.local/share/applications --tmp-overlay`（叠在 $HOME overlay 上） | 读透传、写入消失、宿主干净 |
| E14 | 盒内 `grep overlay /proc/mounts` | `…upperdir=…,userxattr` → bwrap 代传 `userxattr`（非特权 overlay 必需） |
| E15 | 盒内删掉 lower 里的文件后看宿主 upper | 出现 `c--------- 0,0` 的 whiteout + `user.overlay.origin` xattr → upper 必须能放字符设备（vfat/exfat 出局） |
| E16 | `--ro-bind /dev/null ~/.bashrc` | `type=字符特殊文件` 但读写全 EACCES → `nodev` 使该技巧不可用 |
| E17 | `--tmp-overlay` 作用于单个文件 | `Destination is not a directory` → 文件级"写消失"不存在 |
| E18 | 掩蔽目标 `~/.tmux.conf` 是 symlink | `bwrap: Can't mount on symlink destination` → 解析层必须 `canonicalize`（掩蔽 symlink 的目标才是真掩蔽） |
| E19 | bind 源在已被 tmpfs 掩盖的目录里 | 正常：**源按宿主解析、目标按沙盒解析**（stub 放哪里都不受影响） |
| E20 | `--ro-bind-fd` / `--ro-bind-data` 复用同一 fd | 分别报 `Race condition binding dirfd` / `Bad file descriptor` → 用**同一个空文件重复 `--ro-bind`** |
| E21 | udev db `c13:71` 声称 JOYSTICK 但 `/dev/input/event71` 不存在 | udev db 会陈旧 → 绑定前必须验节点存在 |
| E22 | 宿主 socket 名 `wayland-1` 直接传给 `WAYLAND_DISPLAY` | 盒内失败；盒内永远是 `wayland-0`（宿主名只在外面有意义） |
| E23 | `dbus = "portals"` 实测 | `busctl --user list` 只看到 `org.freedesktop.DBus` 与 `org.freedesktop.portal.Desktop`；`Settings.Read appearance/color-scheme` → `uint32 2`；`systemctl --user` 连不上（private socket 已掩蔽） |
| E24 | 设备节点用普通 `--bind` | 盒内挂载带 `nodev`，设备不可用 → 必须 `--dev-bind` |
| E25 | 宿主上跑 `boxpi run agent -- pi` 后的 upper | `.pi/agent/sessions/…jsonl` 在 `~/.local/state/boxpi/agent_pi/upper/`（13M）→ 状态没丢，是**宿主看不见** |
| E26 | `upper/.cache/opencode-console/config.json` | 含 `stats/headers/authorization`、`telemetry/headers/authorization` → 凭据类文件，已加进 `mask_read` |
| E27 | 宿主 `printf SANDBOX-CLIP-TEST-123 \| wl-copy`，盒内 `wl-paste` | 原样读回 → **display 即剪贴板可读** |
| E28 | 盒内 `wayland-info` 的接口清单 | 有 `wl_data_device_manager` v3、`zwp_primary_selection_*`、`org_kde_kwin_fake_input` v6、`zkde_screencast_unstable_v1` v6、`wp_drm_lease_device_v1` |
| E29 | `agent-gui` 盒内 `vulkaninfo --summary` | `deviceName = AMD Custom GPU 0405 (RADV VANGOGH)`，`apiVersion 1.4.363` → **离屏渲染可用且不需要 display** |
| E30 | 盒内 `wl-paste --watch …` 持续跑，期间宿主 `wl-copy` | 盒内日志原样出现新复制内容 → `ext_data_control_manager_v1` 允许**持续监听** |
| E31 | Game Mode（gamescope）下的 socket 名 | `/run/user/1000` 里只有 `gamescope-0`（Wayland）与 `gamescope-0-ei`（EIS/Xwayland 输入），**没有 `wayland-*`** → 原发现逻辑直接报错，已改为认 `wayland-N`/`gamescope-N` |
| E32 | 两种合成器的暴露面 | KWin **68** 个接口（含 fake_input / data-control / primary-selection / zkde_screencast / drm_lease）；gamescope **22** 个（只有 `wl_data_device_manager`，**没有** fake_input 与 data-control） |
| E33 | Game Mode 下 `boxpi run agent -- vulkaninfo` | `deviceName = AMD Custom GPU 0405 (RADV VANGOGH)`，`driverName = radv`，Mesa 26.3.2 → **离屏 Vulkan 两种会话都可用，且不需要 display** |
| E34 | `KWayland::Client::FakeInput` 头文件 | "这是一个特权 Wayland 接口，服务端可以忽略所有事件"；`authenticate()` 会问用户；客户端无法得知结果 → 不能静默注入 |
| E35 | Game Mode 下盒内嵌套 Xwayland | `xdpyinfo` → `name of display: :9`，`/tmp/.X11-unix/X9` 存在 |
| E36 | 盒内跑 `tools/gpu_smoke.c`（真 dispatch 4096 元素 + EGL 离屏清屏读回） | `agent`：`vk: AMD … (RADV VANGOGH) ok` + `gl: radeonsi … ok (pixel 64,128,191)`；`untrusted`（无 gpu-render）：`vk: none` + `gl: llvmpipe … ok` → **软件回退可被识别** |
| E37 | 盒内 `ffmpeg -init_hw_device vaapi=va:/dev/dri/renderD128 … -c:v h264_vaapi` | rc=0 → **VCN 硬件编码只需 render 节点** |
| E38 | 盒内 `clinfo` | `AMD Custom GPU 0405 … OpenCL 3.1`，8 CU（rusticl on RADV） |
| E39 | 盒内 `chromium --headless=new --no-sandbox --use-angle=vulkan --screenshot` | 截图 1039 B；宿主同参数同尺寸 → **渲染路径等价**；`--dump-dom https://example.com` 能拿到完整 DOM |
| E40 | 盒内 `firefox --headless --screenshot` | 成功出图（只告警 userns ENOSPC） |
| E41 | 不带 `--no-sandbox` 的 chromium | `The SUID sandbox helper binary … aborting now` + `ptrace: Operation not permitted` → A14 |
| E42 | `browser` 档盒内 `unshare -U --map-root-user true` | 成功（`agent` 档同命令 → EPERM） |
| E43 | `browser` 档盒内 chromium（`--disable-setuid-sandbox`）的进程 userns | 盒内 shell `user:[4026532525]`，`--type=renderer` / `--type=zygote` `user:[4026532518]` → **浏览器自己的 namespace sandbox 真的起来了** |
| E44 | 盒内再 fork 一层跑 GPU 自检（`browser` 姿态） | 父进程 `spawn` 成功、子进程跑完，bwrap 却以 **255** 退出且无 panic 输出 → 自检改为"helper 作为 payload"直接跑 |
| E45 | `systemd-run --user --scope -p MemoryMax=2G -p TasksMax=512` | scope 内 `memory.max=2147483648`、`pids.max=512` |
| E46 | `boxpi probe untrusted` | `cgroup memory.max` / `memory.swap.max=0` / `pids.max=256` 三项 PASS |
| E47 | 盒内 `dd` 写 /tmp 与 rw 目录 | tmpfs 精确停在 **536870912** B（512MiB）；单文件精确停在 **1073741824** B（RLIMIT_FSIZE） |
| E48 | 盒内 fork 循环（`pids.max=256`） | `sh: fork: retry: 资源暂时不可用` → 任务数上限真实拦截 |
| E49 | 盒内申请 4G（`MemoryMax=2G` + `MemorySwapMax=0`） | 1s 内被 `systemd-oomd` SIGTERM（rc=143）；**只设 `MemoryMax` 时同一申请成功**（zram 兜底） |

### macOS Seatbelt 实测证据（2026-12-15，Apple M1）

| # | 探针 | 结果 |
|---|---|---|
| M1 | 盒内 `tools/macos_gpu_smoke.m`（`agent`、`agent-gui`、`browser`、`productivity`、`game`） | `metal-device: Apple M1`，compute out0=0/out15=45，离屏像素=[26,51,77,255] → **Seatbelt 下 Metal compute 与离屏渲染可用** |
| M2 | `untrusted`（无 GPU 授权）盒内跑 GPU helper | `metal: no device`，rc=2 → **GPU 授权真的在 gate Metal** |
| M3 | display profile 盒内跑 `tools/macos_gui_smoke.m` | `gui-window number>0 screen=true`，自己视图 PNG 5841 B → **WindowServer + AppKit 渲染 + 自己截图可用** |
| M4 | `agent` / `browser` / `untrusted`（`display=none`）盒内跑 GUI helper | window number=0，screen=false，未连上 WindowServer → **fail-closed** |
| M5 | `agent-gui` 盒内 AppKit 文本/按钮渲染 | `font=.AppleSystemUIFont`，PNG 10333 B → **盒内能解析系统字体与控件** |
| M6 | `pbpaste` 宿主 vs `agent-gui` vs `agent` | 宿主 rc=0；两个盒内都 rc=1 → **display 不会暴露 pasteboard** |
| M7 | `screencapture -x` 宿主 vs `agent-gui` | 两者都 rc=1（`could not create image from display`），因为本机宿主会话没有 Screen Recording 权限 → **Seatbelt 不授予全局截屏，TCC 不变** |
| M8 | 六个 profile 全跑 `boxpi probe <profile>` + `boxpi doctor` | 每档 `all checks passed`（含新 Metal + GUI 检查），doctor `everything ready` |
| M9 | 盒内 Firefox headless（`browser`）与 GUI（`browser --display wayland`） | headless `--screenshot` 完成并写出 5763 B PNG；GUI 进程在 10s 超时内保持存活（A16：`browser` 档放行 LaunchServices/AppKit 启动服务） |
| M10 | `untrusted --mem 200M` 下申请 400 MiB | 采样 RSS watchdog 报告 `412M exceeded mem_max 200M`，rc=137 |
| M11 | `untrusted`（512M）下向私有 TMPDIR 写 550 MiB | 私有 tmp watchdog 以 rc=137 杀掉（在 500ms 窗口内写完并退出的会被事后清理） |
| M12 | `untrusted`（`tasks_max=256`）下 fork 循环 | `fork: Resource temporarily unavailable`（RLIMIT_NPROC = per-UID 基线 + 256），rc=128 |

依赖检查：`xdg-dbus-proxy` **未安装**（`dbus=portals` 前需 `pacman -S
xdg-dbus-proxy`）；`Xwayland`、`wayland-info`、`libseccomp.so.2` 均在位
（Linux 宿主；macOS 证据在另一台 Apple M1 上采集）。

## 未决（建议值，可否决）

1. `untrusted` 档 `net` 默认 `none`（与"默认全 host"不冲突：默认值按档位走）。
2. `agent` / `agent-gui` 档 `rw` 只自动加 `--cwd`，不整目录开放（`~/Projects` 整体可写 =
   agent 能改任意项目源码）。
3. 资源上限 v1 是否就上 `systemd-run --user --scope`（结论：是，见 §6.7）。

## 14. 实现状态（对照本文）

| 项 | 状态 | 备注 |
|---|---|---|
| ro 根 + 最小 `/dev` + 新 `/proc` | 已实现 | 盒内 `CapEff=0` |
| overlay-persist / ephemeral / dir-persist / ro | 已实现 | 启动时真挂载探测，失败自动降级并报因 |
| upper 遮罩、flock 串行 | 已实现 | 同 key 并发直接报错 |
| mask_read / mask_exec（目录 tmpfs 或 tmp-overlay、文件 stub 或 ro-bind） | 已实现 | symlink 自动解析 |
| env 白名单 + 指针变量重写 | 已实现 | |
| wayland / 嵌套 Xwayland | 已实现 | `xdpyinfo` 连到盒内 `:9` |
| dbus=portals（接口级白名单） | 已实现 | 见 E23 |
| audio=full、input=joystick、gpu/snd/nvidia | 已实现 | 手柄按 udev db + 节点存在性筛 |
| GPU 离屏自检（真 dispatch + 真 readback） | 已实现 | Linux `tools/gpu_smoke.c`（Vulkan/EGL）；macOS `tools/macos_gpu_smoke.m`（Metal compute/offscreen + MTLCompilerService gate）；进 `probe` 与 `doctor` |
| `examples/apps/*.toml` + `note` 字段 | 已实现 | chromium / ffmpeg / firefox / llama-cli / clinfo 模板 |
| 资源上限（scope + tmpfs size + rlimit） | 已实现 | Linux cgroup scope + tmpfs + rlimit；macOS NPROC/CPU/FSIZE/NOFILE/CORE rlimit + 采样 RSS/私有 tmp watchdog；`probe` 校验生效值（§6.7） |
| `browser` 档（userns=allow + seccomp=off） | 已实现 | chromium/firefox 自带沙盒可用（E42/E43） |
| `agent-gui` profile + `--display` / `--device` | 已实现 | display 一并带出剪贴板风险，摘要里说明 |
| 桌面与 Game Mode 两种会话 | 已实现 | socket 名不同（`wayland-N` / `gamescope-N`），嵌套 X 两种都验过 |
| seccomp std/strict | 已实现 | 手写 cBPF，无 libseccomp 依赖 |
| passthrough / narrow(+硬黑名单) / env | 已实现 | 顺序与约束见 §6.6 |
| 退出时 upper 增量提示 | 已实现 | 把静默分裂变可见 |
| `boxpi learn`（从一次运行推导 apps/*.toml 建议） | 已实现 | macOS：统一日志里的 Seatbelt 拒绝按 payload 进程组过滤后分类（写→`rw`，非硬掩蔽读→`narrow`，硬机密/掩蔽写入/后端缺口/profile 级能力分开列出）+ 私有 HOME 前后快照报告被盒内私建同名路径遮蔽的宿主路径；Linux：只报告 overlay upper 写入（无拒绝日志）。只打印建议——永不改 profile/app 文件，也永不为观察而放宽沙盒 |
| probe / doctor / du / forget / 审计日志 | 已实现 | `probe <env>` 编译命名环境的合并策略（同样的检查）；`du`/`forget` 仍按 persist key 操作 |
| 命名环境（`create` / `enter` / `envs/*.toml`） | 已实现 | 每个环境一个追加式授权文件、`profile` 必填；所有进入命令共享 key `<profile>:<name>`；`enter` 不自动放行 cwd，也不叠加 `apps/*.toml`；`create --from-app` 迁移旧补丁；单写者租约，多开靠 tmux |
| `audio` 仅输出模式 | **未实现** | A4 |
| seatbelt 后端 | 已实现 | macOS：SBPL deny-default profile、私有 dir-persist/ephemeral HOME（含宿主授权 symlink 与只读工具链视图）、mask/exec/rw/passthrough/ro/narrow/共享缓存映射、macOS 机密与执行面掩蔽、容器 socket 文件+Unix 网络双层拒绝、env -i 白名单、GPU（IOKit + MTLCompilerService）与 display（WindowServer + GUI/LaunchServices 启动，pasteboard/securityd/TCC 仍拒绝）映射、browser 档关闭 Firefox 内层沙盒、AppKit GUI/截图探针、rlimit + 采样 watchdog；Linux 专属能力打印 note |
| `rw`/`narrow` 加固 | 已实现 | `rw`/`passthrough`/`ro` 拒绝 `/`、`$HOME`、祖先与共享临时/系统根；`narrow` 必须是已存在、确实被掩蔽的普通文件，按路径分量与 symlink 目标拒绝机密目录树，且只有 rebind 掩蔽父目录内的文件时才在 macOS 追加写规则 |
| 按 profile 共享包缓存 | 已实现 | `cache = "private" | "shared"`；白名单在 `SHARED_CACHE_DIRS`；`agent`/`agent-gui` 共享，其余私有；启动摘要会打印共享缓存 |
| 32 位载荷的 seccomp | 部分 | `std` 下不套用；`strict` 直接杀 |
