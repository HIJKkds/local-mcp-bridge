# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "fastmcp>=2.0",
# ]
# ///
"""One-click controller for local-mcp-bridge skill.

Supports:
- Custom isolated workspace (--workspace) with pre-mkdir subtree security guard
- Granular permissions (--permissions r|rw|rwd) & collision-free soft-delete (--hard-delete opt-in)
- Exact tool allowlist (--tools list_files,read_file,...) & tool catalog (tools subcommand)
- Active time window (--active-window HH:MM-HH:MM, optional --wait-for-window)
- Auto-shutdown timers: --idle-timeout (no access), --idle-edit-timeout (no edits), --ttl (max runtime)
- 3 stable public-URL options: Tailscale Funnel (with per-port rollback & isolation), Cloudflare Named Tunnel, Own VPS
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# Ensure sibling _common.py is importable regardless of working directory
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from fastmcp import Client

from _common import (
    IS_WINDOWS,
    TOOL_CATALOG,
    is_in_active_window,
    kill_pid,
    parse_active_window,
    parse_allowed_extensions,
    parse_cmd_allowlist,
    restrict_dir_mode,
    restrict_file_mode,
)

SERVER_SCRIPT = SCRIPT_DIR / "server.py"
DEFAULT_STATE_ROOT = Path.home() / ".local-mcp-bridge"

TRYCF_URL_RE = re.compile(r"https://([a-z0-9-]+\.trycloudflare\.com)")
TS_URL_RE = re.compile(r"https://([a-z0-9.-]+\.ts\.net(?::\d+)?)")
LHR_DOMAIN_RE = re.compile(r"https://([a-z0-9-]+\.(?:app\.)?lhr\.life)")
SAFE_SSH_TARGET_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$|^[A-Za-z0-9.-]+$")
SAFE_TUNNEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _find_cloudflared() -> str | None:
    found = shutil.which("cloudflared")
    if found:
        return found
    if IS_WINDOWS:
        for candidate in (
            r"C:\Program Files (x86)\cloudflared\cloudflared.exe",
            r"C:\Program Files\cloudflared\cloudflared.exe",
        ):
            if Path(candidate).exists():
                return candidate
    return None


def _find_ssh() -> str | None:
    return shutil.which("ssh")


def _find_tailscale() -> str | None:
    found = shutil.which("tailscale")
    if found:
        return found
    if IS_WINDOWS:
        for candidate in (
            r"C:\Program Files\Tailscale\tailscale.exe",
            r"C:\Program Files (x86)\Tailscale\tailscale.exe",
        ):
            if Path(candidate).exists():
                return candidate
    return None


def _disable_tailscale_funnel(https_port: int = 443) -> None:
    """Disable only the specific Funnel HTTPS port owned by this instance (never global reset)."""
    ts = _find_tailscale()
    if ts:
        subprocess.run(
            [ts, "funnel", f"--https={https_port}", "off"],
            capture_output=True,
            text=True,
            check=False,
        )


def _validate_https_host(raw_url: str, flag_name: str) -> str:
    val = raw_url.strip()
    if not val:
        raise ValueError(f"必须提供 {flag_name}（例如 https://mcp.example.com）")
    parsed = urlparse(val)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"安全拦截：{flag_name} 必须为有效的 https:// 地址（禁止明文 http://）")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError(f"{flag_name} 仅填写根域名（如 https://mcp.example.com），不要附带路径或参数")
    return parsed.netloc


def _validate_ssh_target(target: str) -> str:
    val = target.strip()
    if not val or val.startswith("-") or not SAFE_SSH_TARGET_RE.match(val):
        raise ValueError(f"安全拦截：非法的 SSH 目标格式 ({target})，请使用 user@host 形式")
    return val


def _validate_tunnel_name(name: str) -> str:
    val = name.strip()
    if not val or not SAFE_TUNNEL_NAME_RE.match(val):
        raise ValueError(f"安全拦截：非法的 Cloudflare Tunnel 名称 ({name})")
    return val


def _validate_secret_path_value(sp: str) -> str:
    val = sp.strip()
    if not val.startswith("/"):
        val = f"/{val}"
    val = val.rstrip("/")
    if val in {"", "/", "/mcp"} or len(val) < 12 or any(ch.isspace() for ch in val):
        raise ValueError("安全拦截：--secret-path 禁止使用默认 /mcp 或过短路径（至少 12 位且不含空白字符）")
    return val


def _validate_permissions_and_tools(permissions_raw: str, tools_raw: str) -> tuple[str, str]:
    cleaned = permissions_raw.strip().lower() or "r"
    invalid = set(cleaned) - {"r", "w", "d", "x"}
    if invalid:
        raise ValueError(f"非法的 --permissions 值: {permissions_raw}（仅允许 r/w/d/x 组合，如 r、rw、rwd、rwx）")
    perms_set = set(cleaned)
    canonical_perms = "".join(ch for ch in ("r", "w", "d", "x") if ch in perms_set)

    if not tools_raw.strip():
        return canonical_perms, ""

    requested = [t.strip() for t in tools_raw.split(",") if t.strip()]
    unknown = [t for t in requested if t not in TOOL_CATALOG]
    if unknown:
        raise ValueError(f"未知的工具名称: {', '.join(unknown)}（可用 `mcpctl.py tools` 查看全部可选工具）")
    for tool_name in requested:
        req_perm = TOOL_CATALOG[tool_name]["permission"]
        if req_perm not in perms_set:
            raise ValueError(
                f"安全拦截：工具 '{tool_name}' 需要 '{req_perm}' 权限，但当前 --permissions 仅为 '{canonical_perms}'"
            )
    return canonical_perms, ",".join(dict.fromkeys(requested))


def _check_safe_workspace(workspace: Path, allow_broad_root: bool, state_root: Path) -> None:
    """Validate workspace BEFORE creating it. Blocks broad roots exactly and sensitive trees recursively."""
    resolved = workspace.resolve()
    if allow_broad_root:
        return

    home = Path.home().resolve()
    blocked_exact: set[Path] = {home}
    if resolved.anchor:
        blocked_exact.add(Path(resolved.anchor).resolve())

    blocked_subtrees: list[Path] = [
        (home / ".ssh").resolve(),
        (home / ".aws").resolve(),
        (home / ".gemini").resolve(),
        (home / ".local-mcp-bridge").resolve(),
        state_root.resolve(),
    ]

    if IS_WINDOWS:
        blocked_exact.add(Path(r"C:\Users").resolve())
        win_dir = Path(os.environ.get("WINDIR", r"C:\Windows")).resolve()
        blocked_subtrees.append(win_dir)
    else:
        blocked_exact.update({Path("/").resolve(), Path("/Users").resolve(), Path("/home").resolve()})
        blocked_subtrees.append(Path("/etc").resolve())

    if resolved in blocked_exact:
        raise ValueError(
            f"安全拦截：拒绝将宽泛根目录或主目录作为工作区暴露 ({resolved})。"
            "请指定专用的子文件夹，或在确认风险后显式传入 --allow-broad-root。"
        )

    for forbidden in blocked_subtrees:
        if resolved == forbidden or resolved.is_relative_to(forbidden):
            raise ValueError(
                f"安全拦截：拒绝将敏感目录或其子目录作为工作区暴露 ({resolved} 位于 {forbidden} 内)。"
                "请指定独立的工作文件夹，或在确认风险后显式传入 --allow-broad-root。"
            )


def _is_port_free(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
            return True
        except OSError:
            return False


def _pick_free_port(preferred: int, host: str = "127.0.0.1") -> int:
    if preferred > 0 and _is_port_free(host, preferred):
        return preferred
    start = preferred if preferred > 0 else 8000
    for port in range(start, start + 100):
        if _is_port_free(host, port):
            return port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _is_pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    if IS_WINDOWS:
        res = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        )
        for row in csv.reader(io.StringIO(res.stdout)):
            if len(row) >= 2 and row[1].strip() == str(pid):
                return True
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _spawn_detached(cmd: list[str], log_path: Path, env: dict[str, str] | None = None) -> int:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    restrict_dir_mode(log_path.parent)
    log_fh = log_path.open("w", encoding="utf-8", errors="replace")
    restrict_file_mode(log_path)
    kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": log_fh,
        "stderr": subprocess.STDOUT,
        "env": env or os.environ.copy(),
        "close_fds": True,
    }
    if IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
    else:
        kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(cmd, **kwargs)
        return proc.pid
    finally:
        log_fh.close()


async def _verify_mcp_endpoint(url: str, check_sandbox: bool = False) -> list[str]:
    async with Client(url, timeout=15) as client:
        tools = await client.list_tools()
        tool_names = [t.name for t in tools]
        if not tool_names:
            raise RuntimeError("端点连接成功，但未发现任何 MCP 工具")
        if check_sandbox:
            probe_tool = None
            probe_args: dict[str, Any] = {}
            if "list_files" in tool_names:
                probe_tool, probe_args = "list_files", {"sub_dir": ".."}
            elif "read_file" in tool_names:
                probe_tool, probe_args = "read_file", {"file_path": "../secret.txt"}
            elif "search_text" in tool_names:
                probe_tool, probe_args = "search_text", {"query": "x", "sub_dir": ".."}
            elif "delete_file" in tool_names:
                probe_tool, probe_args = "delete_file", {"file_path": "../secret.txt"}
            elif "make_dir" in tool_names:
                probe_tool, probe_args = "make_dir", {"sub_dir": "../escape_dir"}
            elif "write_file" in tool_names:
                probe_tool, probe_args = "write_file", {"file_path": "../escape.txt", "content": "x"}
            elif "replace_text" in tool_names:
                probe_tool, probe_args = "replace_text", {"file_path": "../escape.txt", "old_text": "a", "new_text": "b"}
            elif "append_file" in tool_names:
                probe_tool, probe_args = "append_file", {"file_path": "../escape.txt", "content": "x"}
            elif "run_command" in tool_names:
                probe_tool, probe_args = "run_command", {"argv": ["python", "--version"], "sub_dir": ".."}

            if probe_tool:
                blocked = False
                try:
                    await client.call_tool(probe_tool, probe_args)
                except Exception as exc:
                    if "安全拦截" in str(exc):
                        blocked = True
                if not blocked:
                    raise RuntimeError(f"沙盒自检失败：{probe_tool} 路径穿越测试未被拦截")
        return tool_names


def _verify_with_retries(url: str, check_sandbox: bool = False, retries: int = 3, delay: float = 2.0) -> list[str]:
    last_err: Exception | None = None
    for attempt in range(retries):
        try:
            return asyncio.run(_verify_mcp_endpoint(url, check_sandbox=check_sandbox))
        except Exception as exc:
            last_err = exc
            if attempt + 1 < retries:
                time.sleep(delay)
    raise RuntimeError(f"MCP 端点校验失败 ({url}): {last_err}")


def _wait_for_local_server(port: int, local_url: str, pid: int, log_path: Path, timeout_s: float = 15.0) -> list[str]:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if not _is_pid_alive(pid):
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-1200:] if log_path.exists() else ""
            raise RuntimeError(f"本地 MCP 服务异常退出。\n日志:\n{tail}")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return _verify_with_retries(local_url, check_sandbox=True, retries=3, delay=1.0)
        time.sleep(0.35)
    raise RuntimeError(f"等待本地 MCP 服务监听 127.0.0.1:{port} 超时")


def _parse_lhr_host(log_text: str) -> str | None:
    latest: str | None = None
    for line in log_text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                if obj.get("type") == "run.localhost.tunnel.registered":
                    data = obj.get("data")
                    if isinstance(data, dict) and isinstance(data.get("address"), str):
                        latest = data["address"].replace("https://", "").replace("http://", "").strip("/")
                        continue
                    subj = obj.get("subject")
                    if isinstance(subj, str) and "." in subj:
                        latest = subj.replace("https://", "").replace("http://", "").strip("/")
                        continue
            except json.JSONDecodeError:
                pass
        match = LHR_DOMAIN_RE.search(line)
        if match:
            latest = match.group(1)
    return latest


def _start_tunnel_cloudflared(port: int, log_path: Path) -> tuple[int, str]:
    cf = _find_cloudflared()
    if not cf:
        raise RuntimeError("未安装 cloudflared")
    pid = _spawn_detached([cf, "tunnel", "--url", f"http://127.0.0.1:{port}"], log_path)
    deadline = time.time() + 22.0
    found_host: str | None = None
    while time.time() < deadline:
        text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
        if "status 429" in text or "Tunnelstore request failed" in text:
            kill_pid(pid)
            raise RuntimeError("trycloudflare.com 返回 429 限流（常见于共享代理 IP），已立即跳过以避免重试风暴")
        if "precheck complete hard_fail=true" in text:
            kill_pid(pid)
            raise RuntimeError("cloudflared 连通性预检失败（TCP/UDP 7844 端口不可达，常见于代理/TUN 拦截），已立即降级")
        if not found_host:
            match = TRYCF_URL_RE.search(text)
            if match:
                found_host = match.group(1)
        if found_host and "Registered tunnel connection" in text:
            return pid, found_host
        if not _is_pid_alive(pid):
            raise RuntimeError(f"cloudflared 提前退出: {text.strip()[-400:]}")
        time.sleep(0.4)
    kill_pid(pid)
    if found_host:
        raise RuntimeError(f"cloudflared 已分配域名 ({found_host}) 但边缘隧道连接未能注册（7844 端口超时）")
    raise RuntimeError("等待 cloudflared 分配公网域名超时")


def _start_tunnel_lhr(port: int, log_path: Path) -> tuple[int, str]:
    ssh = _find_ssh()
    if not ssh:
        raise RuntimeError("未找到系统 ssh 客户端")
    cmd = [
        ssh,
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "BatchMode=yes",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ConnectTimeout=12",
        "-R",
        f"80:127.0.0.1:{port}",
        "nokey@localhost.run",
        "--",
        "--output",
        "json",
    ]
    pid = _spawn_detached(cmd, log_path)
    deadline = time.time() + 20.0
    while time.time() < deadline:
        text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
        host = _parse_lhr_host(text)
        if host:
            return pid, host
        if not _is_pid_alive(pid):
            raise RuntimeError(f"localhost.run SSH 隧道退出: {text.strip()[-400:]}")
        time.sleep(0.4)
    kill_pid(pid)
    raise RuntimeError("等待 localhost.run 分配公网域名超时")


def _start_tunnel_named(
    port: int,
    log_path: Path,
    named_tunnel: str | None,
    named_url: str | None,
) -> tuple[int, str]:
    cf = _find_cloudflared()
    if not cf:
        raise RuntimeError("未安装 cloudflared")
    host = _validate_https_host(named_url or "", "--named-url")
    token = (os.getenv("CLOUDFLARE_TUNNEL_TOKEN") or os.getenv("TUNNEL_TOKEN") or "").strip()
    env = os.environ.copy()
    if token:
        env["TUNNEL_TOKEN"] = token
        cmd = [cf, "tunnel", "run"]
    elif named_tunnel:
        safe_name = _validate_tunnel_name(named_tunnel)
        cmd = [cf, "tunnel", "run", "--url", f"http://127.0.0.1:{port}", safe_name]
    else:
        raise RuntimeError("named 模式需要 --named-tunnel <name> 或环境变量 CLOUDFLARE_TUNNEL_TOKEN")

    pid = _spawn_detached(cmd, log_path, env=env)
    deadline = time.time() + 20.0
    while time.time() < deadline:
        text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
        if "precheck complete hard_fail=true" in text:
            kill_pid(pid)
            raise RuntimeError("Cloudflare Named Tunnel 预检失败（TCP/UDP 7844 端口不可达，请在代理中放行 *.argotunnel.com:7844）")
        if "Registered tunnel connection" in text:
            return pid, host
        if not _is_pid_alive(pid):
            raise RuntimeError(f"Named Tunnel 启动失败: {text.strip()[-400:]}")
        time.sleep(0.4)
    if _is_pid_alive(pid):
        return pid, host
    raise RuntimeError("Named Tunnel 启动超时")


def _start_tunnel_tailscale(port: int, https_port: int, log_path: Path) -> tuple[int | None, str]:
    ts = _find_tailscale()
    if not ts:
        raise RuntimeError(
            "未安装 Tailscale。Windows 可运行: winget install --id Tailscale.Tailscale --exact"
        )
    st = subprocess.run([ts, "status", "--json"], capture_output=True, text=True, check=False)
    if st.returncode == 0 and st.stdout.strip().startswith("{"):
        try:
            st_obj = json.loads(st.stdout)
            backend = st_obj.get("BackendState", "")
            if backend != "Running":
                raise RuntimeError(
                    f"Tailscale 当前未登录或未运行（BackendState={backend}），请先在 Tailscale 客户端完成登录。"
                )
        except json.JSONDecodeError:
            pass

    log_path.parent.mkdir(parents=True, exist_ok=True)
    restrict_dir_mode(log_path.parent)
    log_fh = log_path.open("w", encoding="utf-8", errors="replace")
    restrict_file_mode(log_path)
    kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": log_fh,
        "stderr": subprocess.STDOUT,
        "close_fds": True,
    }
    if IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
    proc = subprocess.Popen([ts, "funnel", "--bg", f"--https={https_port}", str(port)], **kwargs)
    log_fh.close()

    deadline = time.time() + 12.0
    try:
        while time.time() < deadline:
            text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
            if "login.tailscale.com" in text:
                kill_pid(proc.pid)
                raise RuntimeError(
                    "Tailscale Funnel 尚未在你的 Tailnet 启用，请先在浏览器打开以下链接点击启用，然后重试：\n"
                    + text.strip()
                )
            rc = proc.poll()
            if rc is not None:
                if rc != 0:
                    raise RuntimeError(f"tailscale funnel 启动失败 (code={rc}): {text.strip()[:500]}")
                match = TS_URL_RE.search(text)
                if not match:
                    status_res = subprocess.run([ts, "funnel", "status"], capture_output=True, text=True, check=False)
                    match = TS_URL_RE.search((status_res.stdout or "") + "\n" + (status_res.stderr or ""))
                if not match:
                    _disable_tailscale_funnel(https_port)
                    raise RuntimeError(f"tailscale funnel 已启动，但未能解析 *.ts.net 公网域名。\n输出: {text.strip()[:400]}")
                return None, match.group(1)
            time.sleep(0.35)
        text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
        kill_pid(proc.pid)
        raise RuntimeError(f"tailscale funnel 启动超时（可能在等待后台授权）。\n输出:\n{text.strip()[:500]}")
    finally:
        if proc.poll() is None:
            kill_pid(proc.pid)


def _start_tunnel_vps(
    port: int,
    log_path: Path,
    public_domain: str | None,
    vps_ssh: str | None,
    vps_remote_port: int,
    vps_ssh_port: int,
) -> tuple[int | None, str]:
    host = _validate_https_host(public_domain or "", "--public-url")
    if not vps_ssh:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        restrict_dir_mode(log_path.parent)
        log_path.write_text(
            f"External VPS/frp/Caddy reverse proxy mode -> https://{host} -> 127.0.0.1:{port}\n",
            encoding="utf-8",
        )
        restrict_file_mode(log_path)
        return None, host

    safe_target = _validate_ssh_target(vps_ssh)
    if not (1 <= vps_remote_port <= 65535 and 1 <= vps_ssh_port <= 65535):
        raise ValueError("VPS 端口号必须在 1..65535 之间")

    ssh = _find_ssh()
    if not ssh:
        raise RuntimeError("未找到系统 ssh 客户端，无法建立 VPS 反向隧道")
    cmd = [
        ssh,
        "-N",
        "-p",
        str(vps_ssh_port),
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "BatchMode=yes",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ExitOnForwardFailure=yes",
        "-R",
        f"127.0.0.1:{vps_remote_port}:127.0.0.1:{port}",
        "--",
        safe_target,
    ]
    pid = _spawn_detached(cmd, log_path)
    time.sleep(2.5)
    if not _is_pid_alive(pid):
        text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
        raise RuntimeError(f"VPS SSH 反向隧道启动失败: {text.strip()[-400:]}")
    return pid, host


def _state_dir(root: Path, name: str) -> Path:
    safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", name)
    return root / safe_name


def _resolve_secret_path(
    sdir: Path,
    explicit_path: str,
    provider: str,
    rotate_secret: bool,
) -> tuple[str, bool]:
    secret_file = sdir / "secret.txt"
    stable_provider = provider in {"tailscale", "named", "vps"}

    if explicit_path.strip():
        sp = _validate_secret_path_value(explicit_path)
        if stable_provider:
            sdir.mkdir(parents=True, exist_ok=True)
            restrict_dir_mode(sdir)
            secret_file.write_text(sp, encoding="utf-8")
            restrict_file_mode(secret_file)
            return sp, True
        return sp, False

    if stable_provider and not rotate_secret and secret_file.exists():
        saved = secret_file.read_text(encoding="utf-8-sig").strip()
        if saved.startswith("/") and len(saved) >= 12 and saved != "/mcp":
            return saved.rstrip("/"), True

    sp = f"/mcp-{secrets.token_urlsafe(16)}"
    if stable_provider:
        sdir.mkdir(parents=True, exist_ok=True)
        restrict_dir_mode(sdir)
        secret_file.write_text(sp, encoding="utf-8")
        restrict_file_mode(secret_file)
        return sp, True
    return sp, False


def _load_state(sdir: Path) -> dict[str, Any] | None:
    sf = sdir / "state.json"
    if not sf.exists():
        return None
    try:
        return json.loads(sf.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _stop_instance(sdir: Path) -> dict[str, Any]:
    state = _load_state(sdir)
    if not state:
        return {"stopped": False, "message": "未发现运行中的实例"}

    kill_pid(state.get("tunnel_pid"))
    kill_pid(state.get("server_pid"))

    if state.get("provider") == "tailscale":
        ts_https_port = int(state.get("tailscale_https_port", 443))
        _disable_tailscale_funnel(ts_https_port)

    sf = sdir / "state.json"
    if sf.exists():
        sf.unlink()

    return {
        "stopped": True,
        "name": state.get("name"),
        "server_pid": state.get("server_pid"),
        "tunnel_pid": state.get("tunnel_pid"),
        "public_url": state.get("public_url"),
    }


def _detect_windows_proxy() -> str | None:
    if not IS_WINDOWS:
        return os.getenv("HTTPS_PROXY") or os.getenv("HTTP_PROXY")
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ) as key:
            enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
            if enabled:
                server, _ = winreg.QueryValueEx(key, "ProxyServer")
                return str(server)
    except OSError:
        pass
    return os.getenv("HTTPS_PROXY") or os.getenv("HTTP_PROXY")


def cmd_doctor(args: argparse.Namespace) -> int:
    info = {
        "python": sys.version.split()[0],
        "python_executable": sys.executable,
        "uv": shutil.which("uv"),
        "cloudflared": _find_cloudflared(),
        "ssh": _find_ssh(),
        "tailscale": _find_tailscale(),
        "system_proxy": _detect_windows_proxy(),
        "port_8000_free": _is_port_free("127.0.0.1", 8000),
        "cloudflare_tunnel_token_set": bool(os.getenv("CLOUDFLARE_TUNNEL_TOKEN") or os.getenv("TUNNEL_TOKEN")),
    }
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


def cmd_tools(args: argparse.Namespace) -> int:
    print(json.dumps(TOOL_CATALOG, ensure_ascii=False, indent=2))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    sdir = _state_dir(Path(args.state_root), args.name)
    state = _load_state(sdir)
    if not state:
        out = {"running": False, "name": args.name}
    else:
        server_alive = _is_pid_alive(state.get("server_pid"))
        tunnel_pid = state.get("tunnel_pid")
        tunnel_alive = (
            True
            if state.get("provider") in {"local", "tailscale"} or (state.get("provider") == "vps" and not tunnel_pid)
            else _is_pid_alive(tunnel_pid)
        )
        rotated = False
        public_url = state.get("public_url")
        if state.get("provider") == "lhr" and tunnel_alive and state.get("tunnel_log"):
            tlog_path = Path(state["tunnel_log"])
            if tlog_path.exists():
                latest_host = _parse_lhr_host(tlog_path.read_text(encoding="utf-8", errors="replace"))
                if latest_host:
                    latest_url = f"https://{latest_host}{state.get('secret_path', '')}"
                    if latest_url != public_url:
                        public_url = latest_url
                        rotated = True
        out = {
            **state,
            "public_url": public_url,
            "domain_rotated": rotated,
            "server_alive": server_alive,
            "tunnel_alive": tunnel_alive,
            "running": server_alive and tunnel_alive,
        }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_stop(args: argparse.Namespace) -> int:
    sdir = _state_dir(Path(args.state_root), args.name)
    result = _stop_instance(sdir)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_up(args: argparse.Namespace) -> int:
    state_root = Path(args.state_root).expanduser().resolve()
    sdir = _state_dir(state_root, args.name)
    existing = _load_state(sdir)
    if existing and (_is_pid_alive(existing.get("server_pid")) or _is_pid_alive(existing.get("tunnel_pid"))):
        if args.replace:
            _stop_instance(sdir)
        else:
            raise RuntimeError(
                f"实例 '{args.name}' 已在运行中（public_url={existing.get('public_url')}）。"
                "如需重启请传入 --replace，或先执行 stop。"
            )

    if args.idle_timeout < 0 or args.idle_edit_timeout < 0 or args.ttl < 0:
        raise ValueError("--idle-timeout、--idle-edit-timeout 和 --ttl 不能为负数（传 0 表示关闭）")

    permissions, tools_csv = _validate_permissions_and_tools(args.permissions, args.tools)
    allowed_exts_set = parse_allowed_extensions(args.allowed_exts)
    allowed_exts_sorted = sorted(allowed_exts_set)
    cmd_allowlist_set = parse_cmd_allowlist(args.cmd_allowlist)
    cmd_allowlist_sorted = sorted(cmd_allowlist_set)

    run_cmd_enabled = (
        "run_command" in tools_csv.split(",") if tools_csv else ("x" in permissions)
    )
    if run_cmd_enabled and not cmd_allowlist_sorted and not args.allow_any_cmd:
        raise ValueError(
            "安全拦截：开启命令执行（x 权限 / run_command）时，必须提供命令白名单 --cmd-allowlist（如 git,pytest,python），"
            "或在明确了解高风险后显式传入 --allow-any-cmd。"
        )
    if args.cmd_max_timeout <= 0:
        raise ValueError("--cmd-max-timeout 必须 >= 1")

    active_window_raw = args.active_window.strip()
    active_window = parse_active_window(active_window_raw)

    # Security check MUST happen BEFORE workspace.mkdir() so blocked paths are never created.
    workspace = Path(args.workspace).expanduser().resolve()
    _check_safe_workspace(workspace, allow_broad_root=args.allow_broad_root, state_root=state_root)

    provider_req = args.provider.lower()
    has_cf_token = bool((os.getenv("CLOUDFLARE_TUNNEL_TOKEN") or os.getenv("TUNNEL_TOKEN") or "").strip())
    fixed_port_required = (provider_req == "named" and has_cf_token) or (
        provider_req == "vps" and not args.vps_ssh.strip()
    )
    if fixed_port_required:
        if args.port <= 0 or not _is_port_free("127.0.0.1", args.port):
            raise RuntimeError(
                f"端口 127.0.0.1:{args.port} 已被占用。在当前模式（named Token 或 vps 外部反代）下禁止静默顺延端口，"
                "以免与远端反代配置错配；请释放该端口或显式指定与远端一致的 --port。"
            )
        port = args.port
    else:
        port = _pick_free_port(args.port)

    if active_window is not None and not is_in_active_window(active_window):
        if args.wait_for_window:
            print(
                f"[*] 当前时间 ({datetime.now().strftime('%H:%M')}) 未到开启时段 ({active_window_raw})，等待进入时段后自动启动...",
                file=sys.stderr,
                flush=True,
            )
            while not is_in_active_window(active_window):
                time.sleep(15.0)
        else:
            raise RuntimeError(
                f"当前时间 ({datetime.now().strftime('%H:%M')}) 不在指定开启时段 ({active_window_raw}) 内。"
                "如需自动等待到点启动，请加上 --wait-for-window --foreground。"
            )

    workspace.mkdir(parents=True, exist_ok=True)

    secret_path, secret_persisted = _resolve_secret_path(
        sdir,
        args.secret_path,
        provider_req,
        args.rotate_secret,
    )

    state_file = sdir / "state.json"
    local_url = f"http://127.0.0.1:{port}{secret_path}"
    env = os.environ.copy()
    env.update(
        {
            "PYTHONUNBUFFERED": "1",
            "MCP_WORKSPACE_DIR": str(workspace),
            "MCP_SECRET_PATH": secret_path,
            "MCP_HOST": "127.0.0.1",
            "MCP_PORT": str(port),
            "MCP_SERVER_NAME": args.server_name,
            "MCP_PERMISSIONS": permissions,
            "MCP_TOOLS": tools_csv,
            "MCP_HARD_DELETE": "1" if args.hard_delete else "0",
            "MCP_CMD_ALLOWLIST": ",".join(cmd_allowlist_sorted),
            "MCP_ALLOW_ANY_CMD": "1" if args.allow_any_cmd else "0",
            "MCP_CMD_MAX_TIMEOUT": str(args.cmd_max_timeout),
            "MCP_ACTIVE_WINDOW": active_window_raw,
            "MCP_IDLE_TIMEOUT_MINUTES": str(args.idle_timeout),
            "MCP_IDLE_EDIT_TIMEOUT_MINUTES": str(args.idle_edit_timeout),
            "MCP_TTL_MINUTES": str(args.ttl),
            "MCP_STATE_FILE": str(state_file),
        }
    )
    if provider_req == "tailscale":
        ts_exe = _find_tailscale()
        if ts_exe:
            env["MCP_TTL_TAILSCALE_BIN"] = ts_exe
            env["MCP_TTL_TAILSCALE_HTTPS_PORT"] = str(args.tailscale_https_port)
    if args.allowed_exts:
        env["MCP_ALLOWED_EXTS"] = ",".join(allowed_exts_sorted)

    server_log = sdir / "server.log"
    server_pid = _spawn_detached([sys.executable, "-u", str(SERVER_SCRIPT)], server_log, env=env)

    try:
        local_tools = _wait_for_local_server(port, local_url, server_pid, server_log)
    except Exception:
        kill_pid(server_pid)
        raise

    if provider_req == "auto":
        chain: list[str] = []
        if args.named_url and (args.named_tunnel or has_cf_token):
            chain.append("named")
        chain.extend(["cloudflared", "lhr"])
    elif provider_req == "local":
        chain = []
    else:
        chain = [provider_req]

    tunnel_pid: int | None = None
    tunnel_log: str | None = None
    public_url: str | None = None
    active_provider = "local"
    attempts: list[dict[str, str]] = []

    if chain:
        for idx, prov in enumerate(chain):
            tlog = sdir / f"tunnel_{idx}_{prov}.log"
            tpid: int | None = None
            tailscale_activated = False
            try:
                if prov == "named":
                    tpid, host = _start_tunnel_named(port, tlog, args.named_tunnel, args.named_url)
                elif prov == "tailscale":
                    tpid, host = _start_tunnel_tailscale(port, args.tailscale_https_port, tlog)
                    tailscale_activated = True
                elif prov == "vps":
                    tpid, host = _start_tunnel_vps(
                        port,
                        tlog,
                        args.public_url or args.named_url,
                        args.vps_ssh or None,
                        args.vps_remote_port,
                        args.vps_ssh_port,
                    )
                elif prov == "cloudflared":
                    tpid, host = _start_tunnel_cloudflared(port, tlog)
                elif prov == "lhr":
                    tpid, host = _start_tunnel_lhr(port, tlog)
                else:
                    raise RuntimeError(f"未知的隧道 provider: {prov}")

                candidate_url = f"https://{host}{secret_path}"
                public_tools = _verify_with_retries(candidate_url, check_sandbox=False, retries=4, delay=2.5)
                if sorted(public_tools) != sorted(local_tools):
                    raise RuntimeError(f"公网校验工具列表不匹配: local={local_tools}, public={public_tools}")

                tunnel_pid = tpid
                tunnel_log = str(tlog)
                public_url = candidate_url
                active_provider = prov
                attempts.append({"provider": prov, "status": "ok", "url": candidate_url})
                break
            except Exception as exc:
                kill_pid(tpid)
                if tailscale_activated:
                    _disable_tailscale_funnel(args.tailscale_https_port)
                attempts.append({"provider": prov, "status": "failed", "reason": str(exc)})

        if not public_url:
            kill_pid(server_pid)
            raise RuntimeError(
                "所有公网隧道均启动或端到端校验失败：\n" + json.dumps(attempts, ensure_ascii=False, indent=2)
            )

    expires_at = (
        (datetime.now(timezone.utc).astimezone() + timedelta(minutes=args.ttl)).isoformat(timespec="seconds")
        if args.ttl > 0
        else None
    )

    state = {
        "name": args.name,
        "workspace": str(workspace),
        "permissions": permissions,
        "server_name": args.server_name,
        "port": port,
        "secret_path": secret_path,
        "secret_persisted": secret_persisted,
        "local_url": local_url,
        "public_url": public_url,
        "provider": active_provider,
        "tailscale_https_port": args.tailscale_https_port if active_provider == "tailscale" else None,
        "tools": local_tools,
        "allowed_exts": allowed_exts_sorted,
        "cmd_allowlist": cmd_allowlist_sorted if run_cmd_enabled else [],
        "allow_any_cmd": bool(args.allow_any_cmd) if run_cmd_enabled else False,
        "server_pid": server_pid,
        "tunnel_pid": tunnel_pid,
        "started_at": _now_iso(),
        "active_window": active_window_raw or None,
        "idle_timeout_minutes": args.idle_timeout,
        "idle_edit_timeout_minutes": args.idle_edit_timeout,
        "ttl_minutes": args.ttl,
        "expires_at": expires_at,
        "hard_delete": bool(args.hard_delete),
        "attempts": attempts,
        "server_log": str(server_log),
        "tunnel_log": tunnel_log,
    }
    sdir.mkdir(parents=True, exist_ok=True)
    restrict_dir_mode(sdir)
    state_file.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    restrict_file_mode(state_file)

    if args.json:
        print(json.dumps(state, ensure_ascii=False, indent=2), flush=True)
    else:
        print("=" * 64, flush=True)
        print(f"实例名称:       {state['name']}  (provider={active_provider})", flush=True)
        print(f"受限工作区:     {state['workspace']}", flush=True)
        print(f"权限 / 工具:    {permissions}  ->  {', '.join(local_tools)}", flush=True)
        print(f"允许后缀:       {', '.join(allowed_exts_sorted)}", flush=True)
        print(f"本地端点:       {local_url}", flush=True)
        if public_url:
            print(f"公网端点:       {public_url}", flush=True)
        print(f"允许开启时段:   {active_window_raw or '不限'}", flush=True)
        print(
            f"无访问自动终止: {args.idle_timeout} 分钟" if args.idle_timeout > 0 else "无访问自动终止: 已关闭",
            flush=True,
        )
        print(
            f"无编辑自动终止: {args.idle_edit_timeout} 分钟"
            if args.idle_edit_timeout > 0
            else "无编辑自动终止: 已关闭",
            flush=True,
        )
        print(
            f"最长运行上限:   {expires_at} ({args.ttl} 分钟)" if expires_at else "最长运行上限:   已关闭",
            flush=True,
        )
        print("=" * 64, flush=True)

    if args.foreground:
        def _handle_term(signum: int, _frame: Any) -> None:
            raise SystemExit(0)

        signal.signal(signal.SIGTERM, _handle_term)
        if hasattr(signal, "SIGBREAK"):
            signal.signal(signal.SIGBREAK, _handle_term)

        try:
            while True:
                if not _is_pid_alive(server_pid):
                    break
                if tunnel_pid and not _is_pid_alive(tunnel_pid):
                    break
                time.sleep(2.0)
        except (KeyboardInterrupt, SystemExit):
            pass
        finally:
            _stop_instance(sdir)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="local-mcp-bridge 统一控制器")
    parser.add_argument("--state-root", default=str(DEFAULT_STATE_ROOT), help="运行时状态与日志目录")
    parser.add_argument("--name", default="default", help="实例名（支持并行多实例隔离）")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="检查本机环境与可用隧道能力")
    p_doc.set_defaults(func=cmd_doctor)

    p_tools = sub.add_parser("tools", help="列出全部可选 MCP 工具及其所需权限")
    p_tools.set_defaults(func=cmd_tools)

    p_up = sub.add_parser("up", help="一键启动本地 MCP Server + 公网隧道并完成双端自检")
    p_up.add_argument("--workspace", required=True, help="受限工作区目录（BASE_DIR）")
    p_up.add_argument(
        "--permissions",
        default="r",
        help="开放权限组合：r（只读，默认）、rw（读写）、rwd（读写删）；可选加 x 开启命令执行（默认关闭，高风险）",
    )
    p_up.add_argument(
        "--tools",
        default="",
        help="精确指定要开放的工具（逗号分隔，如 list_files,read_file,replace_text）；留空按权限自动选择",
    )
    p_up.add_argument(
        "--cmd-allowlist",
        default="",
        help="开启 x 权限时允许执行的命令名白名单（逗号分隔，如 git,pytest,python,npm,uv；不含路径）",
    )
    p_up.add_argument(
        "--allow-any-cmd",
        action="store_true",
        help="开启 x 权限时放开命令白名单限制（极高风险，仅在完全受控环境显式开启）",
    )
    p_up.add_argument(
        "--cmd-max-timeout",
        type=int,
        default=120,
        help="run_command 单次最大超时时间（秒，默认 120）",
    )
    p_up.add_argument("--hard-delete", action="store_true", help="删除文件时永久删除（默认安全移入 .mcp_trash 回收目录）")
    p_up.add_argument(
        "--provider",
        default="auto",
        choices=["auto", "tailscale", "named", "vps", "cloudflared", "lhr", "local"],
        help="公网隧道策略（固定地址推荐: tailscale / named / vps；临时降级: auto / cloudflared / lhr）",
    )
    p_up.add_argument("--port", type=int, default=8000, help="首选本地监听端口（named Token / vps 无 SSH 模式严格要求端口可用）")
    p_up.add_argument(
        "--tailscale-https-port",
        type=int,
        default=443,
        choices=[443, 8443, 10000],
        help="Tailscale Funnel 对外 HTTPS 端口（默认 443，多实例时可改 8443 / 10000 隔离）",
    )
    p_up.add_argument("--server-name", default="LocalWorkspace", help="MCP Server 展示名")
    p_up.add_argument("--secret-path", default="", help="自定义端点路径（固定域名模式默认自动保存并复用本地随机路径）")
    p_up.add_argument("--rotate-secret", action="store_true", help="强制轮换并生成新的高强度随机端点路径（旧链接立即失效）")
    p_up.add_argument(
        "--exts",
        "--allowed-exts",
        dest="allowed_exts",
        default="",
        help="允许读写的逗号分隔后缀白名单（如 .c,.h,.ts,.tsx,.toml；前缀加 + 如 +.ts,.tsx 表示在默认基础上追加）",
    )
    p_up.add_argument(
        "--active-window",
        default="",
        help="允许开启的本地时段（格式 HH:MM-HH:MM，如 09:00-22:00 或跨夜 22:00-06:00；留空不限）",
    )
    p_up.add_argument(
        "--wait-for-window",
        action="store_true",
        help="若当前未到 --active-window 开始时间，等待进入时段后自动启动",
    )
    p_up.add_argument(
        "--idle-timeout",
        type=int,
        default=30,
        help="MCP 端点连续无有效访问自动终止时间（分钟，默认 30；传 0 关闭）",
    )
    p_up.add_argument(
        "--idle-edit-timeout",
        type=int,
        default=0,
        help="工作区连续无编辑（无写入调用且文件无变化）自动终止时间（分钟，默认 0 关闭）",
    )
    p_up.add_argument(
        "--ttl",
        type=int,
        default=240,
        help="最长运行上限时间（分钟，默认 240；传 0 关闭）",
    )
    p_up.add_argument("--named-tunnel", default="", help="Cloudflare Named Tunnel 名称")
    p_up.add_argument("--named-url", default="", help="Cloudflare Named Tunnel 绑定的 HTTPS 域名")
    p_up.add_argument("--public-url", default="", help="VPS 模式对应的公网 HTTPS 域名（如 https://mcp.example.com）")
    p_up.add_argument("--vps-ssh", default="", help="可选：VPS SSH 反向隧道目标（如 user@vps-ip；留空表示已由外部 frp/Caddy 转发）")
    p_up.add_argument("--vps-ssh-port", type=int, default=22, help="VPS SSH 端口（默认 22）")
    p_up.add_argument("--vps-remote-port", type=int, default=8000, help="VPS 侧监听的回环转发端口（供 Caddy/Nginx 反代）")
    p_up.add_argument("--allow-broad-root", action="store_true", help="显式允许暴露根目录或主目录（高风险）")
    p_up.add_argument("--replace", action="store_true", help="若同名实例已在运行，先停止再重启")
    p_up.add_argument("--foreground", action="store_true", help="前台常驻守护（推荐在 Agent 后台任务/Daemon 模式中使用）")
    p_up.add_argument("--json", action="store_true", help="输出机器可读 JSON")
    p_up.set_defaults(func=cmd_up)

    p_st = sub.add_parser("status", help="查看当前实例状态与公网端点")
    p_st.set_defaults(func=cmd_status)

    p_stop = sub.add_parser("stop", help="一键停止 MCP Server 与隧道进程")
    p_stop.set_defaults(func=cmd_stop)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return args.func(args)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
