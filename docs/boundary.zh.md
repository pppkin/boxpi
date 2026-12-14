# boxpi 安全边界 v1（Linux / bubblewrap 0.13.1）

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
| 形态 | **只做 CLI**（`boxpi run/probe/doctor/du/forget`），无 GUI、无托盘 |
| 后端 | **v1 只有 `bwrap`**；`seatbelt` 只留 `trait Backend` 与映射文档，不实现 |
| 容器 | **agent/untrusted 不给 podman/docker**（socket 永不放行，见 §5） |
| per-app 覆盖 | `apps/<program>.toml` 是**兼容性补丁**：`passthrough`/`rw`/`devices`/`env` 只增；`narrow` 解封必须具名到文件并给 `reason`；私钥类（硬黑名单）永不可解封 |
| profile 与 app 的分工 | profile = 安全姿态（常数、人 review）；app = 兼容性（线性、机械可推导、以后可由 `learn` 生成） |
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
- **I2** `mask_read` 列出的路径在盒内**内容为空**（不是"不存在"）。
- **I3** 未声明的能力不给；policy 里出现未知键 → **fail closed** 报错退出。
- **I4** argv 顺序固定：`基础 ro-bind` → `$HOME overlay` → `passthrough` →
  `机密 mask` → `exec 面 mask` → `rw 授权` → `devices` →
  `runtime(XDG/dbus/wayland)` → `setenv` → `COMMAND`。
  （`passthrough` 必须排在掩蔽**之前**，否则"共享整个目录"会顶掉里面的单文件掩蔽；
  `rw` 排在掩蔽之后，用于纯数据目录。）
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
`seatbelt` 后端把 `overlay-persist` 映射成 `dir-persist` 或**硬失败**（看 policy 是否声明
`allow_degrade`）。**绝不许静默降级成"可写真实 `$HOME`"**。

## 6.6 状态归属：`passthrough` 与 `narrow`

overlay 的副作用是**盒内状态对宿主不可见**。对"盒内外同时用同一份状态"的工具（pi、编辑器、
浏览器 profile），这不是安全需求而是使用摩擦，必须显式处理：

| 原语 | 语义 | 位置 | 例子 |
|---|---|---|---|
| `passthrough = ["~/.pi"]` | 真实绑定宿主目录（可写），排在掩蔽**之前** | app 文件 / `--passthrough` | 盒内 pi 的会话就是宿主的会话 |
| `rw = ["~/Projects"]` | 排在掩蔽之后的普通可写授权 | profile / app / `--rw` | 数据目录 |
| `narrow = ["~/.pi/agent/auth.json"]` | 从 `mask_read` 里移除一项，**仅 app 作用域** | 仅 app 文件 | 盒内 pi 需要自己的凭据 |

`narrow` 的四条约束（缺一条就 fail closed）：

1. **具名到文件**：`narrow = ["~/.ssh"]` 直接拒；只能写具体文件。
2. **必须给 `reason`**：启动摘要和审计日志都会带上。
3. **只能解封 `mask_read`**，不能解封 exec 面（那是持久化面，与凭据无关）。
4. **硬黑名单永不可解封**：`id_*`、`*.pem`、`*.key`、`~/.gnupg/**`、
   `~/.password-store`、`keyrings`、`key4.db`、`logins.json`、`~/.aws/credentials`。

**为什么作用域是 app 而不是全局**：`boxpi run agent -- ./untrusted` 永远不会继承
`pi.toml` 的 `narrow`。也就是说"盒内 pi 能读 pi 的凭据"是**自我访问**，不是泄露；
被隔离的是"别的程序读 pi 的凭据"。

**副作用要认**：`passthrough` = 真共享 = 宿主与盒内写同一目录。若程序自身没有锁
（pi 没有），就必须错开运行，或只 passthrough 只追加的子目录（如
`~/.pi/agent/sessions`）并把 `PI_CODING_AGENT_SESSION_DIR` 指过去。

**静默分裂必须变可见**：`run` 结束时若 upper 有新增文件，打印数量与前三个落点，并给出
`--passthrough` 建议。这条不改变安全属性，纯 UX，但它是"程序跑得通"和"程序用起来顺手"的
分界线。

## 6.7 资源上限（可用性风险，不是保密边界）

| 机制 | 位置 | 兜住什么 |
|---|---|---|
| `systemd-run --user --scope -p MemoryMax= -p MemorySwapMax=0 -p TasksMax= -p CPUQuota=` | 把**整个 boxpi** 重入进 scope（`BOXPI_SCOPED=1` 防重入） | 内存、任务数、CPU |
| `--size` 作用于 `--tmpfs /tmp /var/tmp` | bwrap | 临时目录写满 |
| `RLIMIT_CORE=0` / `RLIMIT_FSIZE` / `RLIMIT_NOFILE` | 父进程 `pre_exec`（bwrap 没有 rlimit 选项） | 单文件写爆、core dump、fd 耗尽 |

**`MemorySwapMax=0` 是必须的**：本机 zram 会兜底，只设 `MemoryMax` 时 4G 申请能成功
（实测）。加上之后同样的申请在 1s 内被终止。

**终止方式不统一，文档要写清楚**：本机 `systemd-oomd` active → 命中时给整个 scope
SIGTERM（退出码 **143**）；若 oomd 的压力窗口（默认 30s）没赶上，内核 OOM 会给
SIGKILL（**137**）。曾观察到一次 90s 才终止 —— 限值确实在，但"多久死"取决于 oomd，
不是即时。

**默认值**（0/空 = 不限）：`untrusted` 2G/256/512M/1G；`agent*`/`browser`/`productivity`
12G/2048/2G/8G；`game` 不限（游戏要用满内存）。`--mem 0 --tasks 0 --cpu 0` 或
`--no-limits` 可关。

## 7. `mask_read`（默认：机密的**内容**为空）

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
~/.bash_history  ~/.zsh_history  ~/.local/share/fish/fish_history  ~/.python_history  ~/.lesshst
```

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

## 9. seccomp（EPERM 列表）

`std` 与 `strict` 都杀：`ptrace process_vm_readv process_vm_writev process_madvise keyctl
add_key request_key name_to_handle_at open_by_handle_at mount_setattr move_mount fsopen
fsconfig fsmount open_tree bpf perf_event_open userfaultfd kexec_load kexec_file_load
init_module finit_module delete_module reboot swapon swapoff unshare setns pivot_root
chroot`
`strict` 额外杀：`io_uring_setup io_uring_enter io_uring_register`
（game/prod 用 `std`；本机 `kernel.io_uring_disabled=0`）。

另外固定：`--unshare-user --disable-userns --assert-userns-disabled`（实测：盒内
`unshare -U` → ENOSPC）、`--new-session`（防 TIOCSTI）、`--die-with-parent`；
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
| userns | deny | deny | **allow** | deny | deny | deny |
| rw | `~/Games`、`~/.local/share/Steam`、`~/.steam`、`~/.wine`、`~/Documents/My Games` | `--cwd` | `~/Documents`、`~/Downloads`、`~/Pictures` | `--cwd` | 无 |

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
| A9 资源耗尽 | fork bomb / 写满磁盘 | `tmpfs --size` + rlimit + `systemd-run --user --scope` 的 cgroup 限制（§6.7） |
| A10 `doc` 门户 | FileChooser 授权后 `/run/user/$UID/doc` 是**用户亲手开的洞** | 只挂当次 id、记录日志、不整目录外借 |
| A14 盒内 setuid helper 全废 | Chromium 的 setuid sandbox 直接 abort（必须 `--disable-setuid-sandbox`）；任何 setuid 都不工作 | 预期行为；要用浏览器自带沙盒就走 `browser` 档 |
| A15 `browser` 档 | 我们没有 seccomp + 放行嵌套 userns，沙盒强度退化为"应用自己的沙盒有多好" | 接受，并在摘要里打印；不要拿它跑任意二进制 |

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

## 12. 后端接口（macOS 预留）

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
rw = ["~/.cache/boxpi-scratch"]
mask_read = ["~/.ssh", "~/.gnupg"]   # profile 只能追加，不能删默认项
mask_exec = "sudo"

[app.pi]                              # apps/pi.toml —— 只描述兼容性
profile     = "agent"
passthrough = ["~/.pi"]
narrow      = ["~/.pi/agent/auth.json"]
reason      = "盒内 pi 需要自己的凭据"
env         = { PI_CODING_AGENT_SESSION_DIR = "~/.pi/agent/sessions" }
rw          = ["~/Projects"]
```

`backend::bwrap` 编译成 argv（§3 I4 顺序）；`backend::seatbelt` 将编译成 SBPL
（`(deny file-write*)` + `(allow file-write* (subpath …))` +
`(deny file-read* (subpath …))` + mach-lookup 白名单；注意 SBPL 后匹配者胜、
`sandbox-exec` 已弃用）。差异必须在 backend 里 fail closed，不允许静默降级。

## 13. 验证矩阵（`boxpi probe <profile>`）

状态：**已可用**；所有 profile 全绿（下面这批 + GPU 自检）。

**必须成功**：GPU 离屏自检（Vulkan compute dispatch + EGL readback，`probe` 里一条）；
读 `/etc/passwd`、`~/.bashrc`、工作目录源码；写 `rw` 目录；`wayland-info`
（display=wayland）；`xdpyinfo`（display=wayland+x11）；手柄有 input 事件
（input=joystick）；`steam`/`firefox`/`code`/`pi -p hi` 冒烟。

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

依赖检查：`xdg-dbus-proxy` **未安装**（`dbus=portals` 前需 `pacman -S
xdg-dbus-proxy`）；`Xwayland`、`wayland-info`、`libseccomp.so.2` 均在位。

## 未决（建议值，可否决）

1. `untrusted` 档 `net` 默认 `none`（与"默认全 host"不冲突：默认值按档位走）。
2. `agent` 档 `rw` 只加 `--cwd`，不整目录开放（`~/Projects` 整体可写 = agent 能改任意
   项目源码）。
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
| GPU 离屏自检（真 dispatch + 真 readback） | 已实现 | `tools/gpu_smoke.c`，进 `probe` 与 `doctor` |
| `examples/apps/*.toml` + `note` 字段 | 已实现 | chromium / ffmpeg / firefox / llama-cli / clinfo 模板 |
| 资源上限（scope + tmpfs size + rlimit） | 已实现 | 见 §6.7；`probe` 校验 cgroup 值 |
| `browser` 档（userns=allow + seccomp=off） | 已实现 | chromium/firefox 自带沙盒可用（E42/E43） |
| `agent-gui` profile + `--display` / `--device` | 已实现 | display 一并带出剪贴板风险，摘要里说明 |
| 桌面与 Game Mode 两种会话 | 已实现 | socket 名不同（`wayland-N` / `gamescope-N`），嵌套 X 两种都验过 |
| seccomp std/strict | 已实现 | 手写 cBPF，无 libseccomp 依赖 |
| passthrough / narrow(+硬黑名单) / env | 已实现 | 顺序与约束见 §6.6 |
| 退出时 upper 增量提示 | 已实现 | 把静默分裂变可见 |
| `boxpi learn`（自动推导 apps） | **未实现** | 下一步 |
| probe / doctor / du / forget / 审计日志 | 已实现 | |
| `audio` 仅输出模式 | **未实现** | A4 |
| seatbelt 后端 | **未实现** | 仅 trait 占位 |
| 32 位载荷的 seccomp | 部分 | `std` 下不套用；`strict` 直接杀 |
