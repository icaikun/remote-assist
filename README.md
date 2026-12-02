# Remote Assist — 端到端加密的零安装跨平台远程技术协助工具

专为 **「远程技术支持 / AI 辅助排错 / 跨系统环境配置」** 设计的轻量级、零客户端安装、端到端加密（AES-256-CBC + HMAC-SHA256）远程协助通道。

支持 **Windows（PowerShell 5.1 / 7）+ macOS + Linux**，对方无需下载任何 `.exe` 或安装后台服务，粘贴一行命令即可接入，**关闭窗口即彻底断开、零残留**。

---

## 核心特性

- **客户端零安装、零落地、关窗即毁**
  - **Windows**：纯内存运行系统自带 PowerShell + `.NET`，自动弹出原生 **实时透明监控小窗**（顶部状态栏、深色实时审计日志、可随时勾选的「每步弹窗确认」开关、窗口置顶开关、红色「立即断开并退出」一键秒断按钮）。
  - **macOS / Linux**：纯内存运行系统自带 `curl + bash + openssl`，不触发 macOS Xcode 弹窗。
- **真·端到端加密（Encrypt-then-MAC）**
  - 每次启动随机生成一次性会话密钥 `$k`，通过 SHA-256 派生独立的 256 位加密密钥与 HMAC 签名密钥。
  - 密钥 `$k` 仅在粘贴接入命令时直接进入对方终端内存，**永不经网络传输**；中转服务器（如 `cpolar`）只能看到 AES-256 密文与 HMAC 标签，篡改任意字节直接拒绝。
- **双端口物理隔离（防反控）**
  - **公网口**（经穿透映射）：仅暴露受随机 Token 保护的脚本获取与客户轮询端点，**无任何命令下发能力**。
  - **控制口**（严格绑定 `127.0.0.1` + 独立随机 `admin_key`）：仅本机 `assist.py` 可调用，绝不暴露公网。
- **多穿透模式无缝切换**
  - 支持 `cpolar`（国内免费随机 HTTPS 域名，彻底隐藏个人 IP/域名）、`ssh-bridge`（自建云服务器低延迟直连）、`localhost.run`（海外免注册 SSH 穿透）、`cloudflared` 与纯本地 `none`。

---

## 工作原理

```text
协助方本机 (assist.py / AI Agent)
   │  ① 仅访问 127.0.0.1 本地管理口（独立 admin_key，不暴露公网）
   ▼
协助方本机 (server.py 双端口隔离)
   │  ② 公网口经 cpolar / 自建反代 映射为临时公网入口
   ▼
公网中转节点（只转发 AES-256-CBC + HMAC-SHA256 密文，看不到任何明文）
   ▲
   │  ③ 对方电脑主动发起反向 HTTPS 长轮询（GET /api/poll 挂起最多 20s 领任务）
   │  ④ 本地执行后将结果加密回传（POST /api/result）
   ▼
被协助方电脑（纯内存运行 PowerShell GUI / Bash，不落盘、关窗即毁）
```

---

## 需要准备哪些资源与依赖？

### 1. 协助方（你的电脑 / 控制端）

| 资源 / 依赖 | 是否必需 | 说明 |
|---|---|---|
| **Python 3.10+** | 必需 | 运行 `server.py` 与 `assist.py` |
| **`cryptography` Python 库** | 必需 | 唯一第三方依赖：`pip install -r requirements.txt` |
| **内网穿透工具（4 选 1）** | 必需（见下表） | 让处于内网的协助方暴露一个临时公网入口 |

### 2. 被协助方（对方电脑 / 客户端）

| 系统 | 需要下载/安装什么？ | 实际调用的系统自带组件 |
|---|---|---|
| **Windows 10 / 11** | **无需安装任何东西** | 系统自带 PowerShell 5.1+ / `.NET`（AES、HMAC、WinForms 监控窗、截屏） |
| **macOS** | **无需安装任何东西** | 系统自带 `bash` + `curl` + `openssl` + `screencapture` |
| **Linux** | **无需安装任何东西** | 系统自带 `bash` + `curl` + `openssl` |

### 3. 四种内网穿透方案对比（按需准备对应资源）

| 模式 (`--tunnel`) | 适用网络 | 需要准备的资源 | 是否暴露个人 IP / 域名 |
|---|---|---|---|
| **`cpolar`（国内默认推荐）** | 国内无梯子电脑秒连 | 1. 免费注册 [cpolar](https://www.cpolar.com) 获取 `authtoken`<br>2. 下载 `cpolar` 客户端放到 `bin/cpolar(.exe)` 或加入 PATH | **完全隐藏**（随机 `*.cpolar.top`） |
| **`ssh-bridge`（自建服务器）** | 国内极速直连（<60ms） | 1. 一台自己的云服务器（有公网 IP + Python 3 + Caddy/Nginx）<br>2. 本机配好免密 SSH 登录该服务器 | 仅露出服务器 IP（可用纯 IP 路由隐藏主域名） |
| **`localhost.run`（海外免注册）** | 海外网络或对方有代理 | 仅需系统自带 `ssh`（零注册、零下载） | **完全隐藏**（随机 `*.lhr.life`） |
| **`cloudflared`** | 海外网络或对方有代理 | 下载官方 `cloudflared` 加入 PATH（免注册） | **完全隐藏**（随机 `*.trycloudflare.com`） |

> **重要提醒**：国内未开代理的客户电脑直连 `localhost.run` / `trycloudflare.com` 容易在 TLS 握手阶段被阻断，**服务国内用户强烈推荐使用 `cpolar` 或 `ssh-bridge`**。

---

## 快速上手（以 `cpolar` 模式为例）

### 第 1 步：安装 Python 依赖
```bash
pip install -r requirements.txt
```

### 第 2 步：准备 `cpolar` 与 `.env` 配置
1. 从 [cpolar 官网](https://www.cpolar.com) 注册免费账号并下载对应系统的 `cpolar` 可执行文件，放入项目 `bin/` 目录（如 `bin/cpolar.exe` 或 `bin/cpolar`），或直接加入系统 PATH。
2. 复制配置模板并填入你的 `CPOLAR_AUTHTOKEN`（也可手动创建 `state/cpolar.yml` 写入 `authtoken: <你的token>`）：
   ```bash
   cp .env.example .env
   ```
   > `.env`、`state/`、`bin/` 均已写入 `.gitignore`，绝不会被误提交到 Git。
3. 可在 `.env` 中通过 `RA_BRAND=你的昵称` 自定义对方监控小窗显示的标题名称。

### 第 3 步：启动服务端
```bash
# 方式 A：前台启动（推荐，实时查看接入日志）
python server.py --tunnel cpolar

# 方式 B：Windows 双击 start.bat，或 macOS/Linux 运行 ./start.sh

# 方式 C：后台启动
python assist.py start --tunnel cpolar
```

启动成功后终端会输出带有一次性随机密钥 `$k` 的一行接入命令：
- **Windows（在 PowerShell 中粘贴回车，自动弹出实时监控小窗）**：
  ```powershell
  [Net.ServicePointManager]::SecurityProtocol=3072; $k='<随机密钥>'; irm https://<随机子域>.cpolar.top/w/<token> | iex
  ```
- **macOS / Linux（在终端粘贴回车）**：
  ```bash
  K='<随机密钥>' bash -c "$(curl -fsSL https://<随机子域>.cpolar.top/m/<token>)"
  ```
- 如需默认开启「每步弹窗/按 Y 确认」模式，使用服务端同时打印的 `?confirm=1` 版本链接；Windows 如需无界面纯终端模式，可加 `?nogui=1`。

### 第 4 步：执行远程协助操作

```bash
# 查看在线客户端与接入命令
python assist.py status

# 测试端到端加密链路延迟
python assist.py ping

# 执行远程命令（强烈建议加 --desc 简短说明，会直接显示在对方监控小窗顶部）
python assist.py exec "python --version" --desc "检查 Python 版本"

# 通过标准输入或脚本文件执行复杂多行脚本（避免引号转义问题）
python assist.py exec --stdin --desc "批量检查网络与端口" < check.ps1
python assist.py exec --script ./fix_env.ps1 --desc "修复环境变量"

# 读写远程文件（支持任意文本与二进制文件）
python assist.py read "C:\project\config.json" --out ./local_copy.json
python assist.py write "C:\project\fix.py" --file ./local_fix.py --desc "写入修复脚本"

# 截取对方当前屏幕（PNG）
python assist.py screenshot --out ./shot.png

# 通知对方客户端安全退出
python assist.py disconnect

# 结束协助（自动先断开所有在线客户端，再关闭本地服务与穿透隧道）
python assist.py stop
```

---

## 进阶：使用自建云服务器 (`--tunnel ssh-bridge`)

如果你有自己的国内云服务器并希望获得最低延迟（无第三方中转）：

1. 参考 [docs/Caddyfile.example](docs/Caddyfile.example) 在云服务器反代中仅放行特定路径（如 `http://YOUR_SERVER_IP/_ra/*`），根路径返回 `404` 避免暴露同机其他服务。
2. 在 `.env` 中填入：
   ```dotenv
   RA_TUNNEL=ssh-bridge
   RA_SSH_HOST=your-vps-alias
   RA_PUBLIC_URL=http://YOUR_SERVER_IP/_ra
   RA_BRIDGE_IP=127.0.0.1
   RA_BRIDGE_PORT=18765
   RA_REVERSE_PORT=18766
   ```
3. 运行 `python server.py --tunnel ssh-bridge`。服务端会通过 SSH 在云服务器上拉起临时内存转发进程，**停止后端口立刻自动关闭，不留常驻监听**。

---

## 目录结构

```text
remote-assist/
├── server.py              # 双端口隔离服务端 + 多穿透引擎启动器
├── assist.py              # 本地控制端 CLI（exec / read / write / screenshot / ping / stop）
├── client_templates.py    # Windows（WinForms 监控窗）与 macOS/Linux 客户端脚本模板
├── crypto_utils.py        # AES-256-CBC + HMAC-SHA256 端到端加密与二进制信封
├── start.bat / start.sh   # 快捷启动脚本
├── requirements.txt       # Python 依赖（仅 cryptography）
├── .env.example           # 环境变量配置模板
├── docs/
│   └── Caddyfile.example  # 自建服务器 Caddy 路由示例（已脱敏）
├── bin/                   # [已忽略] 存放本地 cpolar 可执行文件
└── state/                 # [已忽略] 运行时会话、cpolar.yml 与审计日志
```

---

## 安全与合规声明

- 本工具仅限用于**经对方明确知情并主动授权**的远程技术支持、设备维护与环境排错场景。
- 请勿将带有会话密钥 `$k` 与一次性 Token 的接入命令发送到公开群聊；协助结束后请务必执行 `python assist.py stop` 销毁本次会话与公网入口。
- 本项目按 MIT 协议开源，请遵守当地法律法规，切勿用于任何未经授权的访问。
