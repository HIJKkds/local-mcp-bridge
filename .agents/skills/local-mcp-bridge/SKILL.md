---
name: local-mcp-bridge
description: >-
  引导 Agent 以最少用户操作、最高安全标准一键搭建本地 FastMCP（Streamable HTTP）服务器并暴露为公网 HTTPS 端点，
  用于接入 Gemini 网页版自定义连接器或其他云端 MCP 客户端。
  内置目录沙盒隔离、隐藏敏感文件拦截、本地私有随机路径持久化复用、3 种固定公网地址完整路径（Tailscale Funnel、Cloudflare Named Tunnel、自有 VPS 反代/SSH 隧道）、
  MCP 端点空闲自动终止（默认 30 分钟无访问自动停服并关隧道，可传 --idle-timeout 0 关闭）及双端 MCP 握手自检。
  当用户说“一键搭建 MCP Server”、“把本地文件夹接入 Gemini 网页版”、“配置固定 MCP 公网地址”、“启动/查看/关闭本地 MCP 隧道”时触发。
---

# Local MCP Bridge（安全、低操作门槛的本地 MCP 一键桥接）

本 Skill 通过统一控制器 `scripts/mcpctl.py` 与安全加固服务端 `scripts/server.py`，把本地受限目录安全暴露为公网 HTTPS Streamable HTTP MCP 端点。

**核心原则**：安装、探测、启动、双端校验、复用与自动清理全部由 Agent 自动完成；只把不可替代的浏览器授权/点击留给用户，且所有路径严格受安全护栏约束。

---

## Agent 安全红线（对所有方法生效，严禁违反）

1. **禁止暴露宽泛或敏感目录**：绝不擅自传 `--allow-broad-root`；禁止将磁盘根目录（`/`、`C:\`）、用户主目录或 `.ssh` / `.aws` / `.gemini` / `~/.local-mcp-bridge` 设为 `--workspace`。未指定时默认创建独立空工作区目录。
2. **默认最小权限 + 隐藏文件隔离**：默认 `--profile readonly`（仅 `list_files`、`read_file`，限制纯文本后缀白名单与 1MB 大小，且默认屏蔽 `.env` / `.git` 等隐藏文件与目录）。严禁擅自添加任意 Shell 命令执行或无审批写文件工具。
3. **强制 HTTPS 与高强度随机路径**：禁止向 `--named-url` 或 `--public-url` 传明文 `http://`；禁止使用裸 `/mcp` 短路径。固定方案的随机路径仅保存在本机 `~/.local-mcp-bridge/<name>/secret.txt`（绝不写入 Skill、仓库或暴露的工作区）。
4. **凭据零落地、零回显**：严禁把 `CLOUDFLARE_TUNNEL_TOKEN` / `TUNNEL_TOKEN`、SSH 私钥或 `secret.txt` 写入代码、日志或明文命令行参数（`mcpctl.py` 内部已改为环境变量注入 `TUNNEL_TOKEN`）。
5. **默认开启「空闲自动终止」**：默认 `--idle-timeout 30`（连续 30 分钟无访问**目标随机路径**时自动停服并同步关闭隧道/Funnel，防止公网扫描器刷 `/` 保活）与 `--ttl 240`（4 小时硬上限）。**仅在用户明确要求关闭自动终止时**，才传 `--idle-timeout 0`（或同时 `--ttl 0`）。
6. **Agent 后台运行规范**：在会自动回收非守护子进程的 Agent 宿主环境中，Agent 调用 `up` 时**必须加上 `--foreground` 并以后台守护模式（如 `IsDaemon: true`）运行**，避免命令结束后本地 MCP 进程被宿主回收；用户在自己独立终端手动运行时可省略 `--foreground`。

---

## 标准执行流程（Agent 操作手册）

假设本 Skill 目录为 `<SKILL_DIR>`，优先用 `uv run` 执行（脚本内置 PEP 723 依赖声明，零环境污染）；若无 `uv`，先建独立虚拟环境安装 `fastmcp>=2.0`。

### 第 1 步：静默环境诊断

```bash
uv run "<SKILL_DIR>/scripts/mcpctl.py" doctor
```

### 第 2 步：一次性询问用户确认偏好（必须完整呈现 3 种固定方案）

向用户简要汇报 `doctor` 结果，并一次确认以下 4 项（推荐用多选交互 `ask_question`）：
1. **受限工作区目录（`--workspace`）**：指定隔离文件夹（推荐新建空目录）。
2. **工具权限预设（`--profile`）**：
   - `readonly`（推荐默认：仅 `list_files`、`read_file`）
   - `readonly-search`（增加只读文本检索 `search_text`）
3. **固定公网地址方案（必须输出以下 3 项供用户选择）**：
   - **方案 1：Tailscale Funnel（无自有域名首选 · 0 成本永久固定域名）**
     - 免费获得永久 `https://<device>.<tailnet>.ts.net`，无需买域名、零插页、不限速、不轮换。
   - **方案 2：Cloudflare Named Tunnel（有自有域名首选 · 工业级稳定）**
     - 绑定 Cloudflare 托管的自有域名（如 `https://mcp.example.com`），不走 `trycloudflare.com` 限流池，可叠加 Cloudflare Access。
   - **方案 3：自有 VPS + Caddy / Nginx / frp / SSH 反向隧道（完全自主可控）**
     - 使用自己的云服务器与 HTTPS 域名，不依赖任何第三方隧道商。
4. **空闲自动终止策略（`--idle-timeout`）**：
   - 默认开启：`30` 分钟无有效访问自动关闭本地服务与公网入口（推荐，更安全）
   - 自定义时长（如 `60` 分钟）或显式关闭（`--idle-timeout 0`）

> **关于临时方案**：仅当用户明确表示“只做 5 分钟临时体验，不装工具/不注册账号/无 VPS”时，才使用 `--provider auto`，并提前告知临时域名重启或约 8–10 分钟后可能轮换断连，且同样受空闲自动终止保护。

---

### 第 3 步：按所选方案执行「最少操作 + 零安全隐患」全路径

> **复用说明**：3 种固定方案首次成功运行后会自动将高强度随机路径持久化在本机 `~/.local-mcp-bridge/<name>/secret.txt`。下次再执行同一 `up` 命令将自动复用**完全相同的公网 URL**，无需在 Gemini 中重复添加连接器。

---

#### 方案 1：Tailscale Funnel（`--provider tailscale`）

**安全约束**：Tailscale Funnel 会将本机指定端口暴露至公网，因此**只允许通过 `mcpctl.py` 转发受随机路径与沙盒保护的本地回环端口**；停服或空闲超时后脚本会自动执行 `tailscale funnel --https=443 off`。

1. **自动安装（若 `doctor` 显示未安装）**：
   - Windows：`winget install --id Tailscale.Tailscale --exact --accept-package-agreements --accept-source-agreements --silent`（弹出 UAC 时提醒用户点“允许”）
   - macOS：`brew install --cask tailscale`
   - Linux：`curl -fsSL https://tailscale.com/install.sh | sh`
2. **检查登录状态**：运行 `tailscale status`。若未登录，引导用户在客户端或 `tailscale login` 链接完成登录。
3. **启动并自动引导开启 Funnel（Agent 务必以 Daemon/后台模式运行并加 `--foreground`）**：
   ```bash
   uv run "<SKILL_DIR>/scripts/mcpctl.py" up \
     --workspace "<WORKSPACE_DIR>" \
     --provider tailscale \
     --profile readonly \
     --idle-timeout 30 \
     --ttl 240 \
     --replace \
     --foreground \
     --json
   ```
   - 若 Tailnet 尚未开启 Funnel，脚本会立刻退出并输出一键开启链接（`https://login.tailscale.com/f/funnel?node=...`）。把链接发给用户点击 **Enable Funnel**，用户回复确认后再执行一次同一命令即可完成证书签发与公网握手校验。

---

#### 方案 2：Cloudflare Named Tunnel（`--provider named`）

**安全约束**：
- Token 仅通过环境变量 `CLOUDFLARE_TUNNEL_TOKEN`（或 `TUNNEL_TOKEN`）传递，**严禁**将 Token 拼在命令行参数、脚本文件或聊天回复中。
- `--named-url` 必须为 `https://` 根域名，且建议在 Cloudflare Zero Trust 中仅将该域名指向 `http://127.0.0.1:8000`（严禁指向通配内网段）。

1. **自动安装（若 `doctor` 显示未安装）**：
   - Windows：`winget install --id Cloudflare.cloudflared --exact --accept-package-agreements --accept-source-agreements --silent`
   - macOS：`brew install cloudflared`
   - Linux：按官方发行版包安装 `cloudflared`
2. **绑定方式（优先方式 A，操作最少）**：
   - **方式 A（Token 模式 · 推荐）**：请用户在 Cloudflare Zero Trust（Networks → Tunnels → Create a tunnel）创建隧道并配置 Public Hostname（`mcp.example.com` → `http://127.0.0.1:8000`），在本机当前会话设置环境变量 `CLOUDFLARE_TUNNEL_TOKEN` 后，Agent 执行（Daemon 模式）：
     ```bash
     uv run "<SKILL_DIR>/scripts/mcpctl.py" up \
       --workspace "<WORKSPACE_DIR>" \
       --provider named \
       --named-url "https://mcp.example.com" \
       --profile readonly \
       --idle-timeout 30 \
       --ttl 240 \
       --replace \
       --foreground \
       --json
     ```
   - **方式 B（CLI 登录模式）**：仅首次需要用户完成浏览器授权与 DNS 绑定：
     ```bash
     cloudflared tunnel login
     cloudflared tunnel create my-local-mcp
     cloudflared tunnel route dns my-local-mcp mcp.example.com
     ```
     随后 Agent 执行（Daemon 模式）：
     ```bash
     uv run "<SKILL_DIR>/scripts/mcpctl.py" up \
       --workspace "<WORKSPACE_DIR>" \
       --provider named \
       --named-tunnel "my-local-mcp" \
       --named-url "https://mcp.example.com" \
       --profile readonly \
       --idle-timeout 30 \
       --ttl 240 \
       --replace \
       --foreground \
       --json
     ```
3. **常见排障**：若日志提示 `TCP/UDP 7844` 不可达，提示用户在本地代理/TUN 规则中将 `*.argotunnel.com` 设为直连或切到放行 7844 端口的节点。

---

#### 方案 3：自有 VPS + Caddy / Nginx / frp / SSH 反向隧道（`--provider vps`）

**安全约束**：
- **严禁**在 VPS 上把本地 MCP 的明文 HTTP 端口直接暴露到 `0.0.0.0`（禁止 `GatewayPorts yes` 或 `-R 0.0.0.0:8000:...`）。`mcpctl.py` 强制使用 `-R 127.0.0.1:<remote_port>:127.0.0.1:<local_port>` 仅绑定 VPS 本机回环，必须由 VPS 上的 Caddy/Nginx 终止 TLS 后以 `https://` 对外服务。
- 仅使用 SSH 公钥免密认证（`BatchMode=yes`），严禁在脚本或命令中硬编码密码。

1. **VPS 侧一次性 HTTPS 反向代理（以 Caddy 为例，自动申请并续期证书）**：
   ```caddyfile
   mcp.example.com {
       reverse_proxy 127.0.0.1:8000
   }
   ```
   （如使用 Nginx，upstream 仅填 `http://127.0.0.1:8000`，并配置 `proxy_http_version 1.1;` 与 `proxy_buffering off;` 以支持 Streamable HTTP。）
2. **启动方式（二选一，Agent 均以 Daemon 模式运行并加 `--foreground`）**：
   - **方式 A（内置 SSH 反向隧道，无需部署 frp）**：
     ```bash
     uv run "<SKILL_DIR>/scripts/mcpctl.py" up \
       --workspace "<WORKSPACE_DIR>" \
       --provider vps \
       --public-url "https://mcp.example.com" \
       --vps-ssh "user@your-vps.example.com" \
       --vps-remote-port 8000 \
       --profile readonly \
       --idle-timeout 30 \
       --ttl 240 \
       --replace \
       --foreground \
       --json
     ```
   - **方式 B（本地已由 `frpc` 仅绑定 `127.0.0.1` 转发至 VPS，省略 `--vps-ssh`）**：
     ```bash
     uv run "<SKILL_DIR>/scripts/mcpctl.py" up \
       --workspace "<WORKSPACE_DIR>" \
       --provider vps \
       --public-url "https://mcp.example.com" \
       --profile readonly \
       --idle-timeout 30 \
       --ttl 240 \
       --replace \
       --foreground \
       --json
     ```
     （注意：方式 B 空闲超时或 `stop` 后，本地 MCP 会立即退出使公网返回 `502` 拒绝访问；若长期不用仍建议同步关闭外部 `frpc`。）

---

### 第 4 步：校验后交付接入信息

只有在 `up` 输出完整 JSON（代表**本地沙盒拦截** + **公网 HTTPS `list_tools()` 握手**全部通过）且 `status` 确认 `running: true` 后，才向用户交付：

1. **固定公网 MCP 端点**：输出 `public_url`（提醒末尾**不要加 `/`**）。
2. **Gemini 网页版接入（仅首次需要）**：
   - 打开 `gemini.google.com` → **自定义（Customize）→ 连接器（Connectors）→ + 自定义**（部分账号位于 **设置 → 已关联的应用**）。
   - 填入 `public_url` 保存，确认识别到开放工具（默认 `list_files`、`read_file`）。
   - 保持权限为 **始终询问（Always ask）**，并确认开启 **活动记录 / 历史记录（History）**。
3. **自动关闭与控制说明**：明确告知当前生效的空闲自动终止时长（如 `30 分钟无访问自动停服并关隧道`，如需关闭可传 `--idle-timeout 0`），以及随时说“关闭 MCP”即可立即断开。

---

### 第 5 步：常用维护命令

```bash
# 查看存活状态、公网端点与空闲超时配置
uv run "<SKILL_DIR>/scripts/mcpctl.py" status

# 一键停止本地 MCP Server 并关闭公网隧道 / Tailscale Funnel
uv run "<SKILL_DIR>/scripts/mcpctl.py" stop

# 关闭空闲自动终止（仅在用户明确要求常驻时使用）
uv run "<SKILL_DIR>/scripts/mcpctl.py" up \
  --workspace "<WORKSPACE_DIR>" \
  --provider tailscale \
  --idle-timeout 0 \
  --ttl 0 \
  --replace \
  --foreground \
  --json

# 如怀疑链接泄露，强制轮换生成全新随机路径（旧链接立即作废）
uv run "<SKILL_DIR>/scripts/mcpctl.py" up \
  --workspace "<WORKSPACE_DIR>" \
  --provider tailscale \
  --rotate-secret \
  --replace \
  --foreground \
  --json
```
