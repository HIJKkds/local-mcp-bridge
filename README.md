# local-mcp-bridge

> 一个轻量、安全、面向 AI Agent 一键编排的本地 **FastMCP（Streamable HTTP）** 桥接微 Skill 与控制器——帮助用户以最少操作将本地受限文件夹安全暴露为固定公网 HTTPS 端点，接入 **Gemini 网页版自定义连接器** 或其他云端 MCP 客户端。

## 为什么做这个项目？

把本地 MCP Server 接入云端 AI（如 `gemini.google.com` 自定义连接器）常见 4 个痛点：
1. 临时免费隧道（如 `trycloudflare.com` / `localhost.run`）容易遇到 429 限流、端口拦截或几分钟轮换域名导致断连。
2. 开两个终端手动复制拼接路径、无端到端握手校验，容易填错或撞上 404/插页。
3. 直接暴露本地目录容易忘记目录穿越防护、隐藏敏感文件（`.env` / `.git`）隔离或裸奔 `/mcp` 端点。
4. 用完忘记关进程，导致本地服务长期暴露在公网。

`local-mcp-bridge` 把整套流程收口为一个零全局污染的微 Skill（`SKILL.md` + 2 个 PEP 723 单文件 Python 脚本），让 Agent 自动完成环境探测、安装、启动、本地沙盒自检、公网 HTTPS 握手校验与自动停服。

---

## 目录结构

```text
local-mcp-bridge/
├── .agents/
│   └── skills/
│       └── local-mcp-bridge/
│           ├── SKILL.md           # Agent 触发规范、安全红线与 3 种固定地址全路径引导
│           └── scripts/
│               ├── mcpctl.py      # 统一生命周期控制器（doctor / up / status / stop）
│               └── server.py      # 安全加固版 FastMCP Streamable HTTP 服务端
├── .gitignore
├── LICENSE
└── README.md
```

---

## 核心安全特性

- **严格目录沙盒**：拦截 `../`、绝对路径、符号链接逃逸与敏感根目录（`/`、`C:\`、主目录、`.ssh`、`.aws`、`.gemini`），默认屏蔽 `.env` / `.git` 等隐藏文件与目录。
- **最小权限默认**：默认 `readonly` 预设仅开放 `list_files`、`read_file`（纯文本后缀白名单 + 1MB 单文件上限）；可选 `readonly-search` 增加只读 `search_text`。不开放任何 Shell 执行工具。
- **高强度隐藏端点 + 本地私有复用**：强制拒绝裸 `/mcp` 短路径；固定域名模式自动生成随机 `/mcp-<token>` 并仅保存在本机 `~/.local-mcp-bridge/<name>/secret.txt`，下次重启自动恢复同一 URL（传 `--rotate-secret` 可一键作废旧链接并轮换新路径）。
- **空闲自动终止（默认开启，可关闭）**：纯 ASGI 中间件仅在命中精确 `secret_path` 时刷新活跃时间（公网扫描器探测 `/` 或 `/robots.txt` 不会重置计时器）。默认连续 **30 分钟无有效访问** 自动停服并同步关闭隧道 / Tailscale Funnel；传 `--idle-timeout 0` 可关闭该功能。
- **零凭据命令行泄露**：Cloudflare Tunnel Token 通过 `TUNNEL_TOKEN` 环境变量注入；VPS 模式强制 `https://` 且 SSH 反向转发仅绑定 VPS 本机 `127.0.0.1`（防参数注入、禁明文密码）。

---

## 3 种固定公网地址方案

Agent 会在启动前自动检查环境并引导用户从中选择最合适的一种：

| 方案 | 适用人群 | 特点 |
| :--- | :--- | :--- |
| **1. Tailscale Funnel**（`--provider tailscale`） | **无自有域名首选** | 免费永久固定 `https://<device>.<tailnet>.ts.net`，零插页、不限速、不轮换，只需 1~2 次网页点击 |
| **2. Cloudflare Named Tunnel**（`--provider named`） | **有 Cloudflare 托管域名首选** | 工业级稳定，不走 `trycloudflare.com` 免费池，支持 Token 零本地登录与 Cloudflare Access |
| **3. 自有 VPS + Caddy / frp / SSH**（`--provider vps`） | **已有云服务器用户** | 完全自主可控，内置回环 SSH 反向隧道或对接已有 `frpc`，附 4 行 Caddyfile 自动 HTTPS |

> 仅在明确只需 5 分钟临时体验时，才使用 `--provider auto` 临时降级链。

---

## 安装为 Agent Skill

### 方式 A：直接作为工作区使用
克隆本仓库并在 Antigravity / Codex / Gemini CLI 中打开，`.agents/skills/local-mcp-bridge` 会被自动发现。

### 方式 B：安装为全局 Skill
将 `.agents/skills/local-mcp-bridge` 目录复制到全局 skills 目录：
- Antigravity：`~/.gemini/config/skills/local-mcp-bridge`
- 通用 Agent：`~/.agents/skills/local-mcp-bridge`

安装后直接对 Agent 说：“**帮我一键搭建一个安全的本地 MCP Server 接入 Gemini**”即可。

---

## 手动 CLI 用法

需要 Python 3.10+ 与 `uv`（自动按 PEP 723 安装 `fastmcp>=2.0`，无需手动配置虚拟环境）：

```bash
# 1. 检查本机环境与可用隧道工具
uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py doctor

# 2. 方案 1：Tailscale Funnel（默认 30 分钟无访问自动关闭）
uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py up \
  --workspace "/path/to/isolated_workspace" \
  --provider tailscale \
  --idle-timeout 30

# 2. 方案 2：Cloudflare Named Tunnel（请先在环境变量设置 CLOUDFLARE_TUNNEL_TOKEN）
uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py up \
  --workspace "/path/to/isolated_workspace" \
  --provider named \
  --named-url "https://mcp.example.com" \
  --idle-timeout 30

# 2. 方案 3：自有 VPS + 内置 SSH 反向隧道（VPS 侧 Caddy 反代 127.0.0.1:8000）
uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py up \
  --workspace "/path/to/isolated_workspace" \
  --provider vps \
  --public-url "https://mcp.example.com" \
  --vps-ssh "user@your-vps.example.com" \
  --idle-timeout 30

# 可选：关闭空闲自动终止
uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py up \
  --workspace "/path/to/isolated_workspace" \
  --provider tailscale \
  --idle-timeout 0 --ttl 0

# 查看状态 / 轮换随机路径 / 一键关闭
uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py status
uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py up --workspace "/path/to/isolated_workspace" --provider tailscale --rotate-secret --replace
uv run .agents/skills/local-mcp-bridge/scripts/mcpctl.py stop
```

---

## License

[MIT](./LICENSE)
