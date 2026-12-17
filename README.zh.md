# boxpi

**为不受信任或半信任的工具准备的命名环境 —— 基于 bubblewrap（Linux）与 Seatbelt（macOS）。**

boxpi 把“能读什么、能写什么、能连什么”写成可审阅的 TOML，再交给系统自带的沙盒执行。环境只需创建一次，之后在任何目录 `enter`；其中的工具共享同一个 HOME、同一组授权与同一把租约。它不是容器：没有镜像、守护进程或自建的 namespace，只是围绕进程编译出来的一份策略。

[English](README.md) | 中文

## 模型

三个部件：

- **Profile** —— 安全姿态（`agent`、`game`、`browser`……）：HOME 模型、显示、设备、资源限制。
- **Environment** —— 命名工作区（`envs/<name>.toml`）：一个 profile 加上追加式授权（`ro`、`rw`、`narrow`、`env`……），拥有自己的持久 HOME，persist key 为 `<profile>:<name>`。
- **App patch**（`apps/<program>.toml`）—— 可选兼容补丁，`boxpi run` 临时启动某个程序时套用。

环境是数据，不是常驻进程。`boxpi enter <name>` 把它编译成一条策略，然后启动你的 shell（或指定命令）；此后所有命令共享一个 HOME 与一组授权。状态由单写者租约保护，多开 shell 请用 boxpi 外的 tmux。

`enter` 绝不自动把当前目录加入 `rw`。工作区需要显式授权：环境文件里写 `rw = ["~/projects"]`，或用 `--rw PATH`，一次性需求用 `--cwd-rw`。

## 快速开始

```bash
cargo install boxpi --version 0.2.0   # 或: cargo install --path .
```

### 开发环境

```bash
boxpi create agent --name dev --rw '~/projects'
# 从已有 app patch 迁移，而不是从空白开始：
# boxpi create agent --name dev --from-app pi --rw '~/projects'

boxpi probe dev        # 对合并后的策略做边界自测
boxpi enter dev        # 进入 ~/.config/boxpi/envs/dev.toml 对应的交互 shell
```

在环境里，`pi`、`git`、`wrangler`、`cf`、`mcpgw`、`xcodebuild` 等工具共享同一个私有 HOME 与同一组显式授权。一个最小工作区：

```toml
# ~/.config/boxpi/envs/dev.toml
profile = "agent"
rw = ["~/projects", "~/.pi/agent"]
ro = ["~/.pi", "~/.config/mcpgw"]
narrow = ["~/.pi/agent/auth.json"]
reason = "pi 的自身凭据在这个环境内属于自访问"
```

只加工具真正需要的路径。macOS 上 wrangler/Xcode 状态可用 `rw = ["~/Library/Preferences/.wrangler", "~/Library/Developer/Xcode"]` 与对应 `mach` 授权共享；cf 的 OAuth 凭据保存在盒内私有 HOME（macOS Keychain 保持关闭）。完整说明与配方见[环境指南](docs/environments.zh.md)，边界本身见[边界文档](docs/boundary.zh.md)。

### 游戏环境

```bash
boxpi create game --name play
boxpi enter play -- steam      # 或: boxpi enter play -- ~/Games/SomeGame
```

`game` profile 已提供显示、音频、GPU、手柄输入，以及可写的 `~/Games`、`~/.steam`、`~/.wine` 等路径。需要额外的 mod 或存档目录时显式追加：

```bash
boxpi create game --name play --rw '~/Games/Mods'
boxpi enter play
```

## 命令一览

| 命令 | 用途 |
|---|---|
| `boxpi create <profile> --name <env>` | 写入环境文件（`--from-app`、`--rw`、`--ro`、`--force`） |
| `boxpi enter <env> [-- cmd...]` | 进入环境起 shell 或执行命令（`--rw`、`--ro`、`--cwd-rw`） |
| `boxpi probe <profile\|env>` | 对 profile 或环境做红绿边界自测 |
| `boxpi run <profile> [options] -- <cmd...>` | 临时运行一次；默认按程序名套用 app patch |
| `boxpi learn <profile> [options] -- <cmd...>` | 观察一次运行并推导 app patch 授权建议 |
| `boxpi du` / `boxpi forget <key>` | 查看 / 删除某个 persist key 的状态 |
| `boxpi doctor` | 检查宿主依赖与能力 |

## 配置

```
~/.config/boxpi/envs/<name>.toml              命名环境（推荐）
~/.config/boxpi/apps/<program>.toml           按程序的兼容补丁
~/.config/boxpi/profiles/<name>.toml          整档覆盖内置 profile
~/.local/state/boxpi/<key>/{upper,work,home}  每个 persist key 的持久状态
```

环境文件与 app 补丁都是追加式、fail closed 的：未知键直接报错，机密掩蔽、身份目录树与硬拒绝服务永不可解封。完整字段、迁移配方、安全细则、资源限制与平台说明见[环境指南](docs/environments.zh.md)；边界本身见[边界文档](docs/boundary.zh.md)。
