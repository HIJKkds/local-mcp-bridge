---
name: local-mcp-bridge
description: >-
  引导 Agent 以最少用户操作、最高安全标准一键搭建本地 FastMCP（Streamable HTTP）服务器并暴露为公网 HTTPS 端点，
  用于接入 Gemini 网页版自定义连接器或其他云端 MCP 客户端。
  支持自定义受限工作区、细粒度读写删权限（r/rw/rwd）、精确工具白名单、3 种固定公网地址完整路径（Tailscale Funnel、Cloudflare Named Tunnel、自有 VPS）、
  开启时段控制、最长运行时间（TTL）以及无访问/无编辑自动终止（均可配置或关闭）。
  当用户说“一键搭建 MCP Server”、“把本地文件夹接入 Gemini 网页版”、“配置固定 MCP 公网地址”、“启动/查看/关闭本地 MCP 隧道”时触发。
---

# Local MCP Bridge（安全、低操作门槛的本地 MCP 一键桥接）

本 Skill 通过统一控制器 `scripts/mcpctl.py` 与安全加固服务端 `scripts/server.py`，把本地受限目录安全暴露为公网 HTTPS Streamable HTTP MCP 端点。

---

## Agent 安全红线（对所有方法生效，严禁违反）

1. **禁止暴露宽泛或敏感目录**：绝不擅自传 `--allow-broad-root`；禁止将磁盘根目录（`/`、`C:\`）、用户主目录或 `.ssh` / `.aws` / `.gemini` / `~/.local-mcp-bridge` 设为 `--workspace`。
2. **默认最小权限 + 安全软删 + 命令执行默认关闭**：默认 `--permissions r`（只读），禁止在用户未明确要求时开启 `w`（写）、`d`（删）或 `x`（命令执行）；开启 `d` 时默认软删至 `.mcp_trash`（严禁擅自传 `--hard-delete`）；开启 `x`（`run_command`）时**必须优先要求用户配置 `--cmd-allowlist`**（如 `git,pytest,python`），严禁擅自传 `--allow-any-cmd`，并在交付时强提醒在云端保持 **始终询问（Always ask）**。
3. **工具白名单受权限上限约束**：使用 `--tools` 指定工具时，必须确保所需权限已包含在 `--permissions` 中（脚本会做二次硬校验）。
4. **强制 HTTPS、高强度路径与凭据隔离**：禁止明文 `http://` 公网地址与裸 `/mcp` 路径；严禁将 `CLOUDFLARE_TUNNEL_TOKEN` / `TUNNEL_TOKEN`、SSH 私钥或本机 `secret.txt` 写入代码、日志或聊天回复。
5. **默认自动终止**：默认开启 `--idle-timeout 30`（30 分钟无访问自动停服并关隧道）与 `--ttl 240`（4 小时硬上限）；仅在用户明确要求时才传 `0` 关闭。
6. **Agent 后台运行规范**：在会自动回收非守护子进程的 Agent 环境中，Agent 调用 `up` 时**必须加 `--foreground` 并以 Daemon/后台模式（如 `IsDaemon: true`）运行**。

---

## 可选工具目录（`mcpctl.py tools`）

| 工具名 | 所需权限 | 说明 |
| :--- | :---: | :--- |
| `list_files` | `r` | 列出工作区子目录下的文件和文件夹 |
| `read_file` | `r` | 读取白名单纯文本文件（<=1MB，支持 `start_line`/`end_line` 分页与行号，屏蔽隐藏文件） |
| `search_text` | `r` | 在白名单纯文本文件中按关键词搜索 |
| `write_file` | `w` | 创建或覆写工作区内的纯文本文件（受后缀与 1MB 限制） |
| `replace_text` | `w` | 精准局部替换文件中的指定文本片段（避免整文件覆写，默认要求唯一匹配） |
| `append_file` | `w` | 向工作区内的纯文本文件末尾追加内容 |
| `make_dir` | `w` | 在工作区内创建子目录 |
| `delete_file` | `d` | 删除单个文件（默认安全移入 `.mcp_trash`，禁止递归删目录） |
| `run_command` | `x` | 在工作区内执行命令（默认关闭、无 shell 注入；必须配 `--cmd-allowlist` 或显式 `--allow-any-cmd`） |

---

## 标准执行流程（Agent 操作手册）

假设本 Skill 目录为 `<SKILL_DIR>`，优先用 `uv run` 执行（内置 PEP 723 依赖）。

### 第 1 步：静默环境诊断

```bash
uv run "<SKILL_DIR>/scripts/mcpctl.py" doctor
```

### 第 2 步：一次性确认用户偏好

向用户汇报 `doctor` 结果，并确认以下可选项（未提及项采用安全默认值）：

1. **受限工作区（`--workspace`）**：用户指定的隔离目录（必填）。
2. **权限、工具与文件后缀（`--permissions` / `--tools` / `--exts`）**：
   - 权限：`r`（默认只读，启用 `list_files`、`read_file`、`search_text`）、`rw`（读写，含 `write_file`、`replace_text`、`append_file`、`make_dir`）、`rwd`（读写删，默认软删到 `.mcp_trash` 且防重名覆盖）；**可选高风险项 `+x`**（启用 `run_command`，默认关闭，需搭配 `--cmd-allowlist git,pytest,python` 或显式 `--allow-any-cmd`）。
   - 工具：可留空按权限自动启用对应工具集，或精确指定逗号分隔白名单（如 `--tools list_files,read_file,search_text,replace_text`）。
   - 后缀白名单：`--exts` 可自定义允许操作的文件类型（如 `--exts .c,.h,.ts,.tsx,.toml` 覆盖默认列表，或前缀加 `+` 如 `--exts +.ts,.tsx,.html` 在默认列表上追加）。
3. **固定公网地址方案（必须完整呈现以下 3 项让用户选择）**：
   - **方案 1：Tailscale Funnel（无自有域名首选 · 0 成本永久 `*.ts.net`）**
   - **方案 2：Cloudflare Named Tunnel（有自有域名首选 · 工业级稳定）**
   - **方案 3：自有 VPS + Caddy / Nginx / frp / SSH 反向隧道（完全自主可控）**
   - *(仅用户明确只要 5 分钟临时体验时才用 `--provider auto`，并提前提示域名会变)*
4. **时段与自动终止策略**：
   - `--active-window "HH:MM-HH:MM"`：允许开启的本地时段（如 `09:00-22:00` 或跨夜 `22:00-06:00`，留空不限；配 `--wait-for-window` 可到点自动启动）。
   - `--ttl <分钟>`：最长自动运行时长（默认 `240`，`0` 关闭）。
   - `--idle-timeout <分钟>`：无访问自动终止（默认 `30`，`0` 关闭）。
   - `--idle-edit-timeout <分钟>`：无编辑自动终止（监测写操作与工作区文件变更，默认 `0` 关闭，按需开启如 `30`）。

---

### 第 3 步：按所选方案执行全路径

> 3 种固定方案首次成功后自动把随机路径持久化在本机 `~/.local-mcp-bridge/<name>/secret.txt`，下次重启自动复用同一 URL。

#### 方案 1：Tailscale Funnel（`--provider tailscale`）

1. 未安装时自动安装：Windows `winget install --id Tailscale.Tailscale --exact --accept-package-agreements --accept-source-agreements --silent`；macOS `brew install --cask tailscale`；Linux `curl -fsSL https://tailscale.com/install.sh | sh`。
2. 检查 `tailscale status`，未登录时引导用户完成登录。
3. 以 Daemon 模式启动：
   ```bash
   uv run "<SKILL_DIR>/scripts/mcpctl.py" up \
     --workspace "<WORKSPACE_DIR>" \
     --permissions r \
     --provider tailscale \
     --idle-timeout 30 \
     --ttl 240 \
     --replace --foreground --json
   ```
   若 Tailnet 未开启 Funnel，把脚本输出的一键开启链接发给用户点击后重试同一命令。多实例并行时可通过 `--tailscale-https-port 8443` 或 `10000` 隔离，停止时仅关闭对应端口，不影响其他 Funnel 服务。

#### 方案 2：Cloudflare Named Tunnel（`--provider named`）

1. 未安装时自动安装 `cloudflared`（Windows `winget install --id Cloudflare.cloudflared --exact ...` / macOS `brew install cloudflared`）。
2. **方式 A（Token 模式，推荐）**：在 Cloudflare Zero Trust 创建隧道并映射 `https://mcp.example.com` → `http://127.0.0.1:8000`，在当前会话设置环境变量 `CLOUDFLARE_TUNNEL_TOKEN`（严禁拼入命令行参数），以 Daemon 模式执行：
   ```bash
   uv run "<SKILL_DIR>/scripts/mcpctl.py" up \
     --workspace "<WORKSPACE_DIR>" \
     --permissions r \
     --provider named \
     --named-url "https://mcp.example.com" \
     --idle-timeout 30 \
     --ttl 240 \
     --replace --foreground --json
   ```
   **方式 B（CLI 登录模式）**：首次执行 `cloudflared tunnel login` → `cloudflared tunnel create my-local-mcp` → `cloudflared tunnel route dns my-local-mcp mcp.example.com`，启动时额外传 `--named-tunnel my-local-mcp`。
3. 若报 7844 端口预检失败，提醒用户在代理规则中放行 `*.argotunnel.com:7844`。

#### 方案 3：自有 VPS + Caddy / frp / SSH 反向隧道（`--provider vps`）

1. VPS 侧仅反代回环 `127.0.0.1:8000` 并由 Caddy/Nginx 终止 TLS（禁止 `GatewayPorts yes`）：
   ```caddyfile
   mcp.example.com {
       reverse_proxy 127.0.0.1:8000
   }
   ```
2. 以 Daemon 模式启动（方式 A 使用内置回环 SSH 反向隧道，方式 B 已有 `frpc` 时省略 `--vps-ssh`）：
   ```bash
   uv run "<SKILL_DIR>/scripts/mcpctl.py" up \
     --workspace "<WORKSPACE_DIR>" \
     --permissions r \
     --provider vps \
     --public-url "https://mcp.example.com" \
     --vps-ssh "user@your-vps.example.com" \
     --vps-remote-port 8000 \
     --idle-timeout 30 \
     --ttl 240 \
     --replace --foreground --json
   ```

---

### 第 4 步：交付与常用运维

`up` 返回 JSON 且 `status` 确认 `running: true` 后，交付 `public_url`（末尾无 `/`），引导用户在 `gemini.google.com` 的 **自定义 → 连接器 → + 自定义** 中填入（保持 **始终询问** 并开启 **活动记录 / History**）。

```bash
# 查看状态
uv run "<SKILL_DIR>/scripts/mcpctl.py" status

# 一键停止本地服务并关闭隧道 / Tailscale Funnel
uv run "<SKILL_DIR>/scripts/mcpctl.py" stop

# 强制轮换随机路径（作废旧链接）
uv run "<SKILL_DIR>/scripts/mcpctl.py" up --workspace "<WORKSPACE_DIR>" --provider tailscale --rotate-secret --replace --foreground --json
```
