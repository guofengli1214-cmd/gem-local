# gem-local

极简、零外部依赖（Node.js 22+ 原生模块）的跨平台远程 MCP 服务端。通过官方 **Custom Connected Apps**（Streamable HTTP + OAuth 2.1 + PKCE）让 Gemini 网页版安全访问本地文件、命令、进程、剪贴板、定时任务与浏览器。

- **纯服务端**：无需浏览器插件、无需固定调试端口、单进程即可运行。
- **零依赖**：`dependencies: {}`，开箱即用，无需 `npm install`。
- **OAuth 2.1 + PKCE**：完整实现 RFC 9728 / RFC 8414 元数据发现、DCR 动态客户端注册、一次性配对码授权、Token 仅存 SHA-256 哈希与 Refresh Token 轮换。
- **跨平台**：支持 Linux / macOS / Windows，内置启动脚本、进程守护与开机自启管理。

## 功能列表

### 9 个 MCP 工具

| 工具 | 能力说明 |
| :--- | :--- |
| `read` | 读取文本（支持 1-based `offset`/`limit`）、列出单层目录、**读取图片返回 MCP `image` base64**、**提取 PDF 文本**（优先 `pdftotext`，缺失时自动回退纯 JS 提取） |
| `write` | 在 `rw` 白名单目录内原子创建或覆写 UTF-8 文件 |
| `edit` | 精确替换已有文件中的文本（支持 `replace_all`） |
| `bash` | 在白名单目录内执行命令，支持前台超时自动转后台任务、`action="status"` 查询、`action="kill"` 终止 |
| `search` | 严格限白名单目录内的 `grep` 内容搜索（支持正则/大小写/glob 过滤）与 `glob` 文件名查找，自动跳过越界 symlink 与自保护文件 |
| `process` | 列出进程、查看监听/占用端口、终止进程（**严格限定当前 OS 用户**，禁止杀系统 PID、自身与他用户进程） |
| `clipboard` | 跨平台读写系统剪贴板（Linux `wl-clipboard`/`xclip`/`xsel`、macOS `pbcopy`/`pbpaste`、Windows PowerShell） |
| `cron` | 持久化定时任务调度（支持 5 字段 cron、`@hourly`/`@daily`/`@weekly`、`@every <N><s\|m\|h>`），重启自动恢复，危险命令硬拒绝 |
| `browser` | 启动或控制 **BrowserOS Neo** / **ego-lite**（MCP HTTP 与 CDP 双后端），支持 `status`/`launch`/`tabs`/`open`/`screenshot`/`text`/`click`/`type`/`eval`/`close`；`mcp_url`/`cdp_url` 留空时自动扫描本机监听端口并做 MCP `initialize` / CDP `/json/version` 握手，结果缓存且失效自动重探（不依赖任何第三方配置）；自动解析活跃标签 `page`，截图默认 JPEG 压缩缩放（`quality: 60`、`max_width: 1280`）并支持识别 `Saved output` 通过 `read_output` 回源读取图片 |

### 运维与管理能力

- **进程守护（`supervise`）**：子进程崩溃自动指数退避重启 + 周期性本地健康检查 + 可选隧道掉线检测与自动恢复。
- **开机自启（`service`）**：原生支持 Linux `systemd --user`、macOS `launchd`、Windows 任务计划 / 启动文件夹。
- **端口自动避让**：默认尝试绑定 `8787`（MCP）与 `8788`（本地管理面板），被占用时自动顺延寻找空闲端口并在启动日志提示实际端口；可通过 `strict_ports: true` 严格固定端口。
- **本地管理面板**：仅监听 `127.0.0.1:<admin_port>`（带随机 token 校验），可查看状态、生成配对码、切换审核模式、管理信任规则与查看审计记录。

## 安装

### 环境要求

- **Node.js `>= 22.0.0`**（内置 `fetch`、`WebSocket`、`node:test` 等能力）
- Git（或直接下载源码压缩包）

### 获取代码

```bash
git clone https://github.com/guofengli1214-cmd/gem-local.git
cd gem-local
```

零外部依赖，**不需要**执行 `npm install`。

### 可选系统工具

缺失时 `gem-local` 会返回明确的分平台安装命令，不会抛出原始报错：

- **剪贴板（`clipboard`）**：
  - Linux：安装 `wl-clipboard`（Wayland）、`xclip` 或 `xsel`（X11）之一
  - macOS：系统内置 `pbcopy` / `pbpaste`
  - Windows：系统内置 PowerShell
- **PDF 文本提取（`read`）**：
  - 推荐安装 `poppler`（`pdftotext`）：Debian/Ubuntu `sudo apt install poppler-utils`、macOS `brew install poppler`、Windows `choco install poppler` 或 `winget install oschwartz10612.Poppler`
  - 未安装时自动回退内置纯 JS 提取，并在结果中附带安装提示

## 配置

复制模板生成本地配置文件（`config.json` 已被 `.gitignore` 忽略，请勿提交到仓库）：

```bash
cp config.example.json config.json
```

Windows PowerShell：

```powershell
Copy-Item config.example.json config.json
```

### 核心配置项说明

| 字段 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `public_url` | `""` | 对外暴露的公网 HTTPS 地址（不含 `/mcp` 后缀），例如 `https://your-domain.example.com`。未配置或为 `localhost` 时启动日志会给出明确提醒 |
| `mcp_host` / `mcp_port` | `"127.0.0.1"` / `8787` | MCP 与 OAuth 服务本地监听地址与端口 |
| `admin_host` / `admin_port` | `"127.0.0.1"` / `8788` | 本地管理面板与审批页面监听地址与端口 |
| `strict_ports` | `false` | `false` 时端口被占用自动避让；`true` 时端口冲突直接报错退出 |
| `allowed_roots` | `[]` | 目录白名单数组，每项为 `{ "path": "/abs/path", "mode": "ro" \| "rw" }`。**默认空列表**，不暴露任何目录；建议先用隔离测试目录 `ro` 起步验证连通性，再按需加入正式目录 |
| `approval_enabled` | `false` | 默认 `false`（无审核直行模式，保留硬拒绝与审计日志）；设为 `true` 开启逐项人工审批（网页弹窗 / 终端 / 桌面通知） |
| `approval_timeout_sec` | `60` | 审批模式开启时，等待人工批准的超时时间（秒），超时自动拒绝 |
| `trust_rules` | 暂停否 / 全关 | 审批模式下可配置免审白名单（`write_edit_dirs`、`readonly_commands`、`command_prefixes`），支持 `paused` 一键暂停放行；高危命令永不可被信任规则覆盖 |
| `bash` | `shell: "auto"` | `foreground_timeout_ms`（默认 `20000`）超时自动转为后台任务；`max_output_bytes`（默认 `65536`） |
| `tunnel` | `type: "none"` | 隧道模式与看门狗配置，支持 `none` / `tailscale_funnel` / `cloudflare_tunnel` / `ngrok` |
| `supervisor` | 指数退避 | `restart_delay_ms`、`max_restart_delay_ms`、`stable_reset_ms`、`health_interval_ms`、`health_failure_threshold` |
| `browser` | `browseros-neo` | `profiles` 中的 `mcp_url` / `cdp_url` 留空表示自动扫描本机监听端口并握手识别；填写则使用指定地址 |

### 常用 CLI 命令

```bash
# 直接启动
./scripts/start.sh                  # Linux / macOS
scripts\start.bat                   # Windows
node bin/gem-local.mjs start        # 通用（可追加 --config /path/to/config.json）

# 守护模式启动（自动重启 + 健康检查 + 可选隧道恢复）
./scripts/start-supervised.sh       # Linux / macOS
scripts\start-supervised.bat        # Windows

# 开机自启管理
./scripts/install-service.sh        # Linux / macOS 安装
./scripts/uninstall-service.sh      # Linux / macOS 卸载
scripts\install-service.bat         # Windows 安装
scripts\uninstall-service.bat       # Windows 卸载
node bin/gem-local.mjs service status

# OAuth 与测试
node bin/gem-local.mjs pair         # 生成一次性 OAuth 配对码（10 分钟有效）
node bin/gem-local.mjs init-client  # 创建静态 OAuth client_id / client_secret
node bin/gem-local.mjs revoke-all   # 吊销全部 OAuth Token 与授权码
npm test                            # 运行全部自动化测试
```

## Gemini 网页版连接步骤

1. **配置白名单并启动服务**：编辑 `config.json`，在 `allowed_roots` 中先添加一个隔离测试目录（建议 `"mode": "ro"` 起步），运行 `./scripts/start.sh`（或 `scripts\start.bat`），记住启动日志中的实际 `Local MCP Bind` 端口（默认 `8787`）。
2. **启动 HTTPS 隧道并填入 `public_url`**：参考下方「隧道选项」将 `http://127.0.0.1:<实际 mcp_port>` 暴露为公网 HTTPS 地址，把域名填入 `config.json` 的 `"public_url": "https://<你的公网域名>"`，然后重启 `gem-local`。
3. **获取一次性配对码**：启动日志会自动打印 `Pairing Code`（10 分钟有效、用后即毁）；过期可随时运行 `node bin/gem-local.mjs pair` 重新生成，或在本地管理面板中生成。
4. **在 Gemini 网页版添加 Custom Connected App**：打开 Gemini 网页版 **Settings → Connected Apps / Custom Connected Apps**，填入远程 MCP 地址 `https://<你的公网域名>/mcp`。服务端默认启用 DCR 动态客户端注册（`oauth.dcr_enabled: true`）；如需静态客户端，也可运行 `node bin/gem-local.mjs init-client` 手动填写 `client_id` / `client_secret`。
5. **完成 OAuth 授权确认**：浏览器跳转至 `gem-local` 的本地授权确认页后，输入一次性配对码并点击批准，完成 PKCE（S256）绑定并自动跳回 Gemini。
6. **本地管理面板**：访问启动日志中打印的 `http://127.0.0.1:<admin_port>/?token=<token>`，可随时切换审核模式、管理信任规则、查看审计日志、生成配对码或一键吊销所有 Token。

> **平台提示**：部分 Gemini 网页版 Custom Connected Apps 的 MCP 工具管道在服务端会忽略/剥离标准的 `type: "image"` 内容块，仅将 `type: "text"` 传给模型。`gem-local` 的 `read`（图片）与 `browser`（`screenshot`）均严格返回符合 MCP 规范的 `ImageContent`（含 `isError: false`、驼峰 `mimeType`、压缩后的纯 base64），若网页端仍只展示文本元数据，属于平台侧限制。

## 隧道选项

`gem-local` 不绑定特定隧道服务，`tunnel.type` 默认为 `"none"`（手动管理、不写死端口）：

| `tunnel.type` | 说明 | 启动示例 |
| :--- | :--- | :--- |
| `none` | 默认。使用自建 Nginx/Caddy 或任意反向代理将公网 HTTPS 转发到 `http://127.0.0.1:<实际 mcp_port>` | 在反代中配置 TLS 并反代到 `127.0.0.1:8787` |
| `tailscale_funnel` | 通过 Tailscale Funnel 暴露 HTTPS 端点；`tunnel.https_port` 留 `null` 表示默认端口 | `tailscale funnel --bg [--https=<端口>] <实际 mcp_port>` |
| `cloudflare_tunnel` | 通过 Cloudflare Tunnel（`cloudflared`）暴露端点 | `cloudflared tunnel --url http://127.0.0.1:<实际 mcp_port>` |
| `ngrok` | 通过 ngrok 暴露端点 | `ngrok http <实际 mcp_port>` |

- **Clash / Mihomo 规则模式提示**：若本机使用 Tailscale Funnel 且开启了代理，请确保 Tailscale 域名、`ts.net` 与 `100.64.0.0/10` 网段走 `DIRECT`，可参考 [scripts/clash-direct-rules.yaml](scripts/clash-direct-rules.yaml)。
- **守护与掉线恢复**：在 `config.json` 中设置 `tunnel.enabled: true` 并配合 `supervise` 启动，`TunnelWatchdog` 会定期探测本地与公网健康状态（支持自定义 `tunnel.health_url`）；使用 `cloudflare_tunnel` 或 `ngrok` 时可填写 `tunnel.recover_command` 自动恢复。

## 安全说明

### 审核模式与信任规则

- **默认无审核模式（`approval_enabled: false`）**：工具调用直接执行，适合受信任的个人环境；仍受 OAuth 鉴权、目录白名单、自保护、危险命令硬拒绝与审计日志保护。
- **逐项人工审批模式（`approval_enabled: true`）**：`write`/`edit`/`bash` 等写与执行操作每次执行前需本地人工批准（本地网页弹窗 / 终端交互 / 可选桌面通知），超时自动拒绝。
- **信任规则（仅审批模式下生效）**：可在本地管理面板 `127.0.0.1:<admin_port>` 中配置指定目录 `write/edit` 免审、只读命令免审、指定命令前缀免审，并支持随时增删与一键暂停全部放行。**高危命令永远逐条审批，信任规则无法覆盖**。

### 始终生效的安全红线

- **OAuth 2.1 + PKCE（S256）**：强制校验 `code_challenge`（S256）与一次性配对码；默认仅允许 Google 官方三个 `oauth-redirect` 域名及 Gemini 回调白名单。
- **凭证哈希存储**：`client_secret`、`access_token`、`refresh_token` 与授权码在磁盘（`data/oauth-store.json`）仅存 SHA-256 哈希；支持 Refresh Token 轮换与复用检测整族吊销。
- **目录白名单与路径防护**：严格区分 `ro` / `rw`，每次操作执行 `realpath` 校验防 `..` 穿越与 symlink 逃逸；`write`/`edit` 使用原子写入；**自保护机制**禁止读取、搜索或修改 `config.json` 与 `data/`。
- **危险命令硬拒绝**：内置规则直接拦截 `rm -rf /`、`mkfs`/格式化、写入裸设备、`sudo`/`su`/提权、fork bomb、`curl | sh` 远程管道执行、关机重启与破坏性系统配置修改等命令（无论是否开启审核模式）。
- **进程隔离**：`process` 工具的 `kill` 操作严格限定当前 OS 用户，禁止终止 PID 1、系统进程或 `gem-local` 自身。
- **本地隔离**：MCP 与 Admin 端口默认仅绑定 `127.0.0.1`；管理面板要求随机 token 并做同源校验。
- **审计日志**：所有操作写入 `data/audit.jsonl`（JSONL 格式），记录时间、工具、脱敏参数摘要、决策结果、命中规则与耗时，不记录明文密钥、Token 或配对码。

## 跨平台说明

| 能力 | Linux | macOS | Windows |
| :--- | :--- | :--- | :--- |
| 启动脚本（自动清除代理环境变量） | `./scripts/start.sh` / `./scripts/start-supervised.sh` | `./scripts/start.sh` / `./scripts/start-supervised.sh` | `scripts\start.bat` / `scripts\start-supervised.bat` |
| 开机自启（`service install/uninstall`） | `systemd --user` unit | `launchd` LaunchAgent | 任务计划程序（`schtasks`）/ 启动文件夹 VBS |
| 桌面审批通知（可选） | `notify-send` | `osascript` | PowerShell Toast 通知 |
| 剪贴板（`clipboard`） | `wl-clipboard` / `xclip` / `xsel` | `pbcopy` / `pbpaste` | PowerShell |
| Shell 自动识别（`bash.shell: "auto"`） | `/bin/bash`（回退 `sh`） | `/bin/bash`（回退 `sh`） | PowerShell / `cmd.exe` |
| 路径处理 | Node.js `path` 模块原生跨平台兼容 | Node.js `path` 模块原生跨平台兼容 | Node.js `path` 模块原生跨平台兼容 |

## 许可证

本项目基于 [MIT License](LICENSE) 开源。
