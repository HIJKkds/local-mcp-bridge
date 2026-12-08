# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "fastmcp>=2.0",
# ]
# ///
"""Hardened local FastMCP Streamable HTTP server for local-mcp-bridge skill.

Security features:
- Loopback-only binding (127.0.0.1)
- Strict directory sandbox with symlink/traversal escape prevention
- Blocks hidden dotfiles/dotdirs (e.g. .env, .git, .ssh) by default
- Pure-text extension allowlist + file size cap
- High-entropy secret endpoint path (refuses bare /mcp)
- Idle auto-shutdown (only valid requests to secret_path reset the timer; configurable, 0=disabled)
- Hard max TTL cap (configurable, 0=disabled)
- Full teardown on expiry (kills tunnel PID from state.json + disables Tailscale Funnel if active)
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

import uvicorn
from fastmcp import FastMCP
from starlette.middleware import Middleware

IS_WINDOWS = os.name == "nt"

DEFAULT_ALLOWED_EXTENSIONS = {
    ".txt",
    ".md",
    ".json",
    ".csv",
    ".py",
    ".log",
    ".yaml",
    ".yml",
}

SERVER_NAME = os.getenv("MCP_SERVER_NAME", "LocalWorkspace")
BASE_DIR = Path(os.getenv("MCP_WORKSPACE_DIR", "./mcp_workspace")).resolve()
BASE_DIR.mkdir(parents=True, exist_ok=True)

MAX_FILE_SIZE_BYTES = int(os.getenv("MCP_MAX_FILE_BYTES", str(1 * 1024 * 1024)))
PROFILE = os.getenv("MCP_PROFILE", "readonly").strip().lower()
ALLOW_HIDDEN = os.getenv("MCP_ALLOW_HIDDEN", "0").strip() == "1"

_raw_exts = os.getenv("MCP_ALLOWED_EXTS", "").strip()
if _raw_exts:
    ALLOWED_EXTENSIONS = {
        ext.strip().lower() if ext.strip().startswith(".") else f".{ext.strip().lower()}"
        for ext in _raw_exts.split(",")
        if ext.strip()
    }
else:
    ALLOWED_EXTENSIONS = set(DEFAULT_ALLOWED_EXTENSIONS)

mcp = FastMCP(SERVER_NAME)


def _has_hidden_segment(rel_path: Path) -> bool:
    return any(part.startswith(".") and part not in {".", ".."} for part in rel_path.parts)


def _safe_path(relative_path: str) -> Path:
    """Resolve path and verify it stays strictly within BASE_DIR and avoids hidden sensitive entries."""
    target = (BASE_DIR / relative_path).resolve()
    try:
        rel = target.relative_to(BASE_DIR)
    except ValueError as exc:
        raise ValueError("安全拦截：禁止访问工作区之外的路径") from exc
    if not ALLOW_HIDDEN and _has_hidden_segment(rel):
        raise ValueError("安全拦截：默认禁止访问隐藏文件或隐藏目录（如 .env / .git）")
    return target


@mcp.tool()
def list_files(sub_dir: str = "") -> list[str]:
    """列出本地工作区指定子目录下的文件和文件夹名称"""
    target = _safe_path(sub_dir)
    if not target.exists() or not target.is_dir():
        raise FileNotFoundError(f"目录不存在: {sub_dir}")
    names: list[str] = []
    for p in target.iterdir():
        if not ALLOW_HIDDEN and p.name.startswith("."):
            continue
        names.append(p.name)
    return sorted(names)


@mcp.tool()
def read_file(file_path: str) -> str:
    """安全读取本地工作区内的纯文本文件内容（受后缀白名单与大小限制）"""
    target = _safe_path(file_path)
    if not target.exists() or not target.is_file():
        raise FileNotFoundError(f"文件不存在: {file_path}")

    if target.suffix.lower() not in ALLOWED_EXTENSIONS:
        raise ValueError(f"安全拦截：不允许读取 {target.suffix or '(无后缀)'} 类型的文件")

    if target.stat().st_size > MAX_FILE_SIZE_BYTES:
        limit_kb = MAX_FILE_SIZE_BYTES // 1024
        raise ValueError(f"安全拦截：文件超过 {limit_kb} KB 大小限制")

    return target.read_text(encoding="utf-8")


if PROFILE == "readonly-search":

    @mcp.tool()
    def search_text(query: str, sub_dir: str = "", max_results: int = 30) -> list[dict[str, Any]]:
        """在受限工作区允许的文本文件中按关键词搜索匹配行（大小写不敏感）"""
        if not query or not query.strip():
            raise ValueError("搜索关键词不能为空")
        root = _safe_path(sub_dir)
        if not root.exists() or not root.is_dir():
            raise FileNotFoundError(f"目录不存在: {sub_dir}")

        needle = query.lower()
        cap = max(1, min(int(max_results), 100))
        matches: list[dict[str, Any]] = []

        for path in sorted(root.rglob("*")):
            if len(matches) >= cap:
                break
            try:
                resolved = path.resolve()
                rel_obj = resolved.relative_to(BASE_DIR)
            except ValueError:
                continue
            if not ALLOW_HIDDEN and _has_hidden_segment(rel_obj):
                continue
            if not resolved.is_file():
                continue
            if resolved.suffix.lower() not in ALLOWED_EXTENSIONS:
                continue
            try:
                if resolved.stat().st_size > MAX_FILE_SIZE_BYTES:
                    continue
                rel = rel_obj.as_posix()
                with resolved.open("r", encoding="utf-8", errors="ignore") as fh:
                    for lineno, line in enumerate(fh, start=1):
                        if needle in line.lower():
                            matches.append(
                                {
                                    "file": rel,
                                    "line": lineno,
                                    "text": line.rstrip("\r\n")[:300],
                                }
                            )
                            if len(matches) >= cap:
                                break
            except OSError:
                continue

        return matches


class IdleActivityMiddleware:
    """Pure ASGI middleware that tracks activity ONLY on the exact secret MCP endpoint path.

    Random internet scans against /, /mcp, or /.well-known/* will NOT reset the idle timer.
    """

    def __init__(self, app: Any, secret_path: str, on_activity: Callable[[], None]) -> None:
        self.app = app
        self.secret_path = secret_path.rstrip("/")
        self.on_activity = on_activity

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "http":
            req_path = (scope.get("path") or "").rstrip("/")
            if req_path == self.secret_path:
                self.on_activity()
        await self.app(scope, receive, send)


def _kill_pid(pid: int | None) -> None:
    if not pid or pid <= 0:
        return
    if IS_WINDOWS:
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            capture_output=True,
            text=True,
            check=False,
        )
    else:
        try:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass


def _cleanup_on_shutdown() -> None:
    """Tear down associated tunnel process, Tailscale Funnel, and state.json upon auto-shutdown."""
    state_file_raw = os.getenv("MCP_STATE_FILE", "").strip()
    if state_file_raw:
        sf = Path(state_file_raw)
        if sf.exists():
            try:
                state = json.loads(sf.read_text(encoding="utf-8"))
                tunnel_pid = state.get("tunnel_pid")
                if isinstance(tunnel_pid, int) and tunnel_pid > 0:
                    _kill_pid(tunnel_pid)
            except Exception:
                pass
            try:
                sf.unlink()
            except OSError:
                pass

    ts_bin = os.getenv("MCP_TTL_TAILSCALE_BIN", "").strip()
    if ts_bin:
        ts_exe = ts_bin if Path(ts_bin).exists() else shutil.which("tailscale")
        if ts_exe:
            try:
                subprocess.run(
                    [ts_exe, "funnel", "--https=443", "off"],
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
            except Exception:
                pass


def _start_watchdogs(
    idle_seconds: float,
    ttl_seconds: float,
    get_last_activity: Callable[[], float],
) -> None:
    if idle_seconds <= 0 and ttl_seconds <= 0:
        return

    started_at = time.monotonic()
    poll_interval = 1.0 if (0 < idle_seconds <= 60 or 0 < ttl_seconds <= 60) else 5.0

    def _loop() -> None:
        while True:
            time.sleep(poll_interval)
            now = time.monotonic()
            if idle_seconds > 0 and (now - get_last_activity()) >= idle_seconds:
                print(
                    f"[*] MCP 端点已连续 {idle_seconds:.0f} 秒无有效访问，触发空闲自动终止并清理隧道。",
                    flush=True,
                )
                _cleanup_on_shutdown()
                os._exit(0)
            if ttl_seconds > 0 and (now - started_at) >= ttl_seconds:
                print(
                    f"[*] 达到最长运行上限 ({ttl_seconds:.0f} 秒)，触发 TTL 自动终止并清理隧道。",
                    flush=True,
                )
                _cleanup_on_shutdown()
                os._exit(0)

    thread = threading.Thread(target=_loop, daemon=True, name="mcp-watchdog")
    thread.start()


def _validate_secret_path(raw_path: str) -> str:
    sp = raw_path.strip() or f"/mcp-{secrets.token_urlsafe(16)}"
    if not sp.startswith("/"):
        sp = f"/{sp}"
    sp = sp.rstrip("/")
    if sp in {"", "/", "/mcp"} or len(sp) < 12:
        raise ValueError("安全拦截：MCP_SECRET_PATH 禁止使用默认 /mcp 或短路径（至少 12 位高强度路径）")
    return sp


def main() -> None:
    host = os.getenv("MCP_HOST", "127.0.0.1").strip()
    if host not in {"127.0.0.1", "localhost", "::1"} and os.getenv("MCP_ALLOW_NON_LOOPBACK") != "1":
        print(
            f"安全拦截：拒绝监听非本机地址 {host}（如需覆盖请显式设置 MCP_ALLOW_NON_LOOPBACK=1）",
            file=sys.stderr,
            flush=True,
        )
        sys.exit(2)

    port = int(os.getenv("MCP_PORT", "8000"))
    secret_path = _validate_secret_path(os.getenv("MCP_SECRET_PATH", ""))

    idle_sec_override = os.getenv("MCP_IDLE_TIMEOUT_SECONDS", "").strip()
    if idle_sec_override:
        idle_seconds = max(0.0, float(idle_sec_override))
    else:
        idle_seconds = max(0.0, float(os.getenv("MCP_IDLE_TIMEOUT_MINUTES", "30")) * 60.0)

    ttl_seconds = max(0.0, float(os.getenv("MCP_TTL_MINUTES", "240")) * 60.0)

    activity_state = {"last": time.monotonic()}

    def _touch() -> None:
        activity_state["last"] = time.monotonic()

    _start_watchdogs(idle_seconds, ttl_seconds, lambda: activity_state["last"])

    local_url = f"http://{host}:{port}{secret_path}"
    print("=" * 60, flush=True)
    print(f"[*] 服务名称:       {SERVER_NAME} (profile={PROFILE})", flush=True)
    print(f"[*] 受限工作区目录: {BASE_DIR}", flush=True)
    print(f"[*] 本地监听地址:   {local_url}", flush=True)
    print(
        f"[*] 空闲自动终止:   {idle_seconds / 60:.1f} 分钟 (0=已关闭)"
        if idle_seconds > 0
        else "[*] 空闲自动终止:   已关闭",
        flush=True,
    )
    print(
        f"[*] 最长运行 TTL:   {ttl_seconds / 60:.1f} 分钟 (0=已关闭)"
        if ttl_seconds > 0
        else "[*] 最长运行 TTL:   已关闭",
        flush=True,
    )
    print(f"MCP_READY_URL={local_url}", flush=True)
    print("=" * 60, flush=True)

    app = mcp.http_app(
        path=secret_path,
        transport="streamable-http",
        middleware=[
            Middleware(
                IdleActivityMiddleware,
                secret_path=secret_path,
                on_activity=_touch,
            )
        ],
    )
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
