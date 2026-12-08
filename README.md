# local-mcp-bridge

将本地受限工作区以 **FastMCP（Streamable HTTP）** 安全暴露为固定公网 HTTPS 端点（适用于 Gemini 网页版自定义连接器等云端 MCP 客户端），内置目录沙盒、隐藏文件隔离、随机路径与超时自动关闭。

---

## 一、作为 Agent Skill 安装

1. **工作区方式**：克隆本仓库并在 Antigravity / Codex / Gemini CLI 中直接打开，`.agents/skills/local-mcp-bridge` 会自动加载。
2. **全局安装**：将 `.agents/skills/local-mcp-bridge` 复制到 `~/.gemini/config/skills/local-mcp-bridge`（或 `~/.agents/skills/local-mcp-bridge`）。
3. **直接使用**：对 Agent 说“帮我一键搭建本地 MCP Server 接入 Gemini”，按提示选择工作区、权限、工具、时段与公网方案即可。

---

## 二、手动操作步骤

前置依赖：Python 3.10+、`uv`（首次运行自动按 PEP 723 安装 `fastmcp`）。

### 1. 检查本机环境与可用工具

```bash
# 检查 Python / uv / tailscale / cloudflared / ssh 状态
uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py doctor

# 查看所有可选工具及所需权限
uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py tools
```

### 2. 启动服务（3 种固定公网方案任选其一）

#### 方案 A：Tailscale Funnel（无自有域名推荐，免费固定 `*.ts.net`）

1. 安装并登录 Tailscale（Windows: `winget install --id Tailscale.Tailscale --exact`；macOS: `brew install --cask tailscale`）。
2. 启动桥接（首次未开 Funnel 时，按终端提示点击 Tailscale 官方启用链接后重跑即可）：
   ```bash
   uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py up \
     --workspace "/path/to/workspace" \
     --provider tailscale
   ```

#### 方案 B：Cloudflare Named Tunnel（有 Cloudflare 托管域名推荐）

1. 安装 `cloudflared`（Windows: `winget install --id Cloudflare.cloudflared --exact`；macOS: `brew install cloudflared`）。
2. 在 Cloudflare Zero Trust 创建隧道，将 `mcp.example.com` 指向 `http://127.0.0.1:8000`，并在当前终端设置环境变量 `CLOUDFLARE_TUNNEL_TOKEN`。
3. 启动桥接：
   ```bash
   uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py up \
     --workspace "/path/to/workspace" \
     --provider named \
     --named-url "https://mcp.example.com"
   ```
   *(若使用本地 `cloudflared tunnel login` 创建的隧道，改传 `--named-tunnel <Tunnel名称>`。)*

#### 方案 C：自有 VPS + Caddy / frp / SSH 反向隧道

1. 在 VPS 上用 Caddy 反代回环端口（自动签发 HTTPS 证书）：
   ```caddyfile
   mcp.example.com {
       reverse_proxy 127.0.0.1:8000
   }
   ```
2. 启动桥接（内置 SSH 反向隧道；若已用 `frpc` 转发可省略 `--vps-ssh`）：
   ```bash
   uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py up \
     --workspace "/path/to/workspace" \
     --provider vps \
     --public-url "https://mcp.example.com" \
     --vps-ssh "user@your-vps.example.com" \
     --vps-remote-port 8000
   ```

### 3. 接入 Gemini 网页版

1. 复制终端输出的 `public_url`（末尾不要加 `/`）。
2. 打开 `gemini.google.com` → **自定义（Customize）→ 连接器（Connectors）→ + 自定义**（部分账号在 **设置 → 已关联的应用**），粘贴 URL 保存。
3. 确认已开启账号的 **活动记录 / History**，工具权限建议保持 **始终询问（Always ask）**。

> 固定方案会自动将随机路径保存在本机 `~/.local-mcp-bridge/<name>/secret.txt`，下次运行 `up` 自动恢复相同链接，无需重新配置 Gemini。

---

## 三、常用可选参数说明

| 功能 | 参数 | 默认值 | 示例 |
| :--- | :--- | :--- | :--- |
| 指定工作区 | `--workspace` | 必填 | `--workspace "/path/to/workspace"` |
| 指定权限（读写删/执行） | `--permissions` | `r`（只读：含读/列/搜索） | `--permissions r` / `rw` / `rwd`；可选加 `x` 启用 `run_command`（默认关闭） |
| 指定工具白名单 | `--tools` | 按权限自动启用 | `--tools list_files,read_file,replace_text` |
| 命令执行白名单（需 `x` 权限） | `--cmd-allowlist` | 空（禁止执行） | `--permissions rwx --cmd-allowlist git,pytest,python,uv` |
| 放开任意命令（极高风险） | `--allow-any-cmd` | 关闭 | `--permissions rwdx --allow-any-cmd` |
| 命令单次超时上限 | `--cmd-max-timeout` | `120` 秒 | `--cmd-max-timeout 60` |
| 自定义文件后缀白名单 | `--exts` | `.txt,.md,.json,.csv,.py,.log,.yaml,.yml` | `--exts .c,.h,.ts,.tsx,.toml` 或追加 `--exts +.ts,.tsx,.html` |
| 永久删除（默认软删到 `.mcp_trash`） | `--hard-delete` | 关闭 | `--permissions rwd --hard-delete` |
| Tailscale 多实例端口隔离 | `--tailscale-https-port` | `443` | `--tailscale-https-port 8443`（可选 `443/8443/10000`） |
| 指定开启时段 | `--active-window` | 不限 | `--active-window "09:00-22:00"`（支持跨夜 `22:00-06:00`） |
| 未到时段自动等待启动 | `--wait-for-window` | 关闭 | `--active-window "09:00-22:00" --wait-for-window --foreground` |
| 最长自动运行时间 | `--ttl` | `240` 分钟 | `--ttl 120`（`0` 表示关闭） |
| 多久无访问自动终止 | `--idle-timeout` | `30` 分钟 | `--idle-timeout 15`（`0` 表示关闭） |
| 多久无编辑自动终止 | `--idle-edit-timeout` | `0`（关闭） | `--idle-edit-timeout 30`（监测写调用与文件修改） |
| 轮换随机路径（作废旧链接） | `--rotate-secret` | 关闭 | `--rotate-secret --replace` |
| 独立多实例隔离 | `--name` | `default` | `mcpctl.py --name projA up ...` |

### 综合示例

```bash
# 开放读写删权限、指定工具与代码后缀、限定 09:00-22:00 开启、20 分钟无编辑或 30 分钟无访问自动停服
uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py up \
  --workspace "/path/to/workspace" \
  --provider tailscale \
  --permissions rwd \
  --tools list_files,read_file,search_text,replace_text,write_file,delete_file \
  --exts "+.ts,.tsx,.html,.css,.toml" \
  --active-window "09:00-22:00" \
  --idle-timeout 30 \
  --idle-edit-timeout 20 \
  --ttl 240

# 可选：按需开启受控命令执行（仅允许白名单内的命令名，无 shell 注入）
uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py up \
  --workspace "/path/to/workspace" \
  --provider tailscale \
  --permissions rwx \
  --cmd-allowlist git,pytest,python,uv \
  --idle-timeout 30
```

---

## 四、状态查询与关闭

```bash
# 查看运行状态与当前公网端点
uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py status

# 一键停止本地服务并关闭隧道 / Tailscale Funnel
uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py stop
```

## License

[MIT](./LICENSE)
