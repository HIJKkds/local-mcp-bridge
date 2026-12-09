# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "fastmcp>=2.0",
# ]
# ///
"""Hardened local FastMCP Streamable HTTP server for local-mcp-bridge skill.

Capabilities:
- Loopback-only binding (127.0.0.1) & high-entropy secret path (refuses /mcp)
- Strict directory sandbox + hidden file/dir isolation + extension check before exists()
- Granular permissions: r (read), w (write), d (delete) — default r
- Exact tool allowlist (--tools), double-checked against permissions
- Collision-free soft-delete to <BASE_DIR>/.mcp_trash by default
- Active time window enforcement (--active-window HH:MM-HH:MM)
- Auto-shutdown watchdogs:
  - Idle access timeout (scanner-proof, resets only on exact secret_path)
  - Idle edit timeout (resets on MCP write/delete calls OR local workspace file edits, skips heavy dirs)
  - Hard max runtime TTL
- Full teardown on expiry (kills tunnel PID from state.json + disables only this instance's Tailscale Funnel port)
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

# Ensure sibling _common.py is importable regardless of working directory
_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import uvicorn
from fastmcp import FastMCP
from starlette.middleware import Middleware

from _common import (
    TOOL_CATALOG,
    is_in_active_window,
    kill_pid,
    parse_active_window,
    parse_allowed_extensions,
    parse_cmd_allowlist,
)

HEAVY_SKIP_DIRS = {
    "node_modules",
    "__pycache__",
    "venv",
    "dist",
    "build",
    "target",
}
MAX_FINGERPRINT_FILES = 5000

SERVER_NAME = os.getenv("MCP_SERVER_NAME", "LocalWorkspace")
BASE_DIR = Path(os.getenv("MCP_WORKSPACE_DIR", "./mcp_workspace")).resolve()
BASE_DIR.mkdir(parents=True, exist_ok=True)

MAX_FILE_SIZE_BYTES = int(os.getenv("MCP_MAX_FILE_BYTES", str(1 * 1024 * 1024)))
ALLOW_HIDDEN = os.getenv("MCP_ALLOW_HIDDEN", "0").strip() == "1"
HARD_DELETE = os.getenv("MCP_HARD_DELETE", "0").strip() == "1"
STATELESS_HTTP = os.getenv("MCP_STATELESS_HTTP", "1").strip() != "0"
TRASH_DIR_NAME = ".mcp_trash"

ALLOWED_EXTENSIONS = parse_allowed_extensions(os.getenv("MCP_ALLOWED_EXTS", ""))
CMD_ALLOWLIST = parse_cmd_allowlist(os.getenv("MCP_CMD_ALLOWLIST", ""))
ALLOW_ANY_CMD = os.getenv("MCP_ALLOW_ANY_CMD", "0").strip() == "1"
CMD_MAX_TIMEOUT_SECONDS = max(1, min(int(os.getenv("MCP_CMD_MAX_TIMEOUT", "120")), 600))
CMD_MAX_OUTPUT_CHARS = int(os.getenv("MCP_CMD_MAX_OUTPUT_CHARS", "32768"))

_SENSITIVE_CHILD_ENV_KEYS = {
    "CLOUDFLARE_TUNNEL_TOKEN",
    "TUNNEL_TOKEN",
    "MCP_SECRET_PATH",
    "MCP_STATE_FILE",
    "MCP_TTL_TAILSCALE_BIN",
}


def _parse_permissions(raw: str) -> set[str]:
    cleaned = raw.strip().lower() or "r"
    invalid = set(cleaned) - {"r", "w", "d", "x"}
    if invalid:
        raise ValueError(f"非法的权限字符: {''.join(sorted(invalid))}（仅允许 r/w/d/x 组合）")
    return set(cleaned)


def _resolve_enabled_tools(perms: set[str], raw_tools: str) -> list[str]:
    if raw_tools.strip():
        requested = [t.strip() for t in raw_tools.split(",") if t.strip()]
        unknown = [t for t in requested if t not in TOOL_CATALOG]
        if unknown:
            raise ValueError(f"未知的工具名称: {', '.join(unknown)}（可选: {', '.join(TOOL_CATALOG)}）")
        for tool_name in requested:
            req_perm = TOOL_CATALOG[tool_name]["permission"]
            if req_perm not in perms:
                raise ValueError(
                    f"安全拦截：工具 '{tool_name}' 需要 '{req_perm}' 权限，但当前仅授权 '{''.join(sorted(perms))}'"
                )
        return list(dict.fromkeys(requested))

    # Consistent with TOOL_CATALOG: every tool whose required permission is granted is enabled by default.
    return [name for name, meta in TOOL_CATALOG.items() if meta["permission"] in perms]


PERMISSIONS = _parse_permissions(os.getenv("MCP_PERMISSIONS", "r"))
ENABLED_TOOLS = _resolve_enabled_tools(PERMISSIONS, os.getenv("MCP_TOOLS", ""))

if "run_command" in ENABLED_TOOLS and not CMD_ALLOWLIST and not ALLOW_ANY_CMD:
    raise ValueError(
        "安全拦截：启用 run_command（x 权限）时必须配置 MCP_CMD_ALLOWLIST（如 git,pytest,python），"
        "或显式设置 MCP_ALLOW_ANY_CMD=1。"
    )

_ACTIVITY_STATE = {
    "last_access": time.monotonic(),
    "last_edit": time.monotonic(),
}


def _touch_access() -> None:
    _ACTIVITY_STATE["last_access"] = time.monotonic()


def _touch_edit() -> None:
    now = time.monotonic()
    _ACTIVITY_STATE["last_edit"] = now
    _ACTIVITY_STATE["last_access"] = now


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


def _check_ext_allowed(path: Path) -> None:
    if path.suffix.lower() not in ALLOWED_EXTENSIONS:
        raise ValueError(f"安全拦截：不允许操作 {path.suffix or '(无后缀)'} 类型的文件")


mcp = FastMCP(SERVER_NAME)

if "list_files" in ENABLED_TOOLS:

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


if "read_file" in ENABLED_TOOLS:

    @mcp.tool()
    def read_file(
        file_path: str,
        start_line: int | None = None,
        end_line: int | None = None,
        with_line_numbers: bool | None = None,
    ) -> str:
        """安全读取本地工作区内的纯文本文件；支持 start_line/end_line（1-based 闭区间）分页读取并附带行号"""
        target = _safe_path(file_path)
        _check_ext_allowed(target)
        if not target.exists() or not target.is_file():
            raise FileNotFoundError(f"文件不存在: {file_path}")
        if target.stat().st_size > MAX_FILE_SIZE_BYTES:
            limit_kb = MAX_FILE_SIZE_BYTES // 1024
            raise ValueError(f"安全拦截：文件超过 {limit_kb} KB 大小限制")

        content = target.read_text(encoding="utf-8")
        ranged = start_line is not None or end_line is not None
        show_numbers = ranged if with_line_numbers is None else bool(with_line_numbers)

        if not ranged and not show_numbers:
            return content

        lines = content.splitlines()
        total = len(lines)
        rel = target.relative_to(BASE_DIR).as_posix()

        s = 1 if start_line is None else int(start_line)
        e = total if end_line is None else int(end_line)
        if s < 1:
            raise ValueError("start_line 必须 >= 1")
        if end_line is not None and e < s:
            raise ValueError(f"end_line ({e}) 不能小于 start_line ({s})")

        if total == 0:
            return f"# {rel} (0 lines)"
        if s > total:
            return f"# {rel} (total {total} lines; start_line={s} 超出文件行数)"

        actual_end = min(e, total)
        sliced = lines[s - 1 : actual_end]
        if show_numbers:
            width = len(str(actual_end))
            body = "\n".join(f"{idx:>{width}}: {line}" for idx, line in enumerate(sliced, start=s))
        else:
            body = "\n".join(sliced)
        return f"# {rel} (lines {s}-{actual_end} of {total})\n{body}"


if "search_text" in ENABLED_TOOLS:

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


if "write_file" in ENABLED_TOOLS:

    @mcp.tool()
    def write_file(file_path: str, content: str, overwrite: bool = True) -> str:
        """在受限工作区内创建或覆写纯文本文件（受后缀白名单与大小限制）"""
        target = _safe_path(file_path)
        _check_ext_allowed(target)
        encoded = content.encode("utf-8")
        if len(encoded) > MAX_FILE_SIZE_BYTES:
            limit_kb = MAX_FILE_SIZE_BYTES // 1024
            raise ValueError(f"安全拦截：写入内容超过 {limit_kb} KB 大小限制")
        if target.exists():
            if target.is_dir():
                raise IsADirectoryError(f"目标是目录而非文件: {file_path}")
            if not overwrite:
                raise FileExistsError(f"文件已存在且 overwrite=False: {file_path}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(encoded)
        _touch_edit()
        return f"已写入 {target.relative_to(BASE_DIR).as_posix()} ({len(encoded)} bytes)"


if "replace_text" in ENABLED_TOOLS:

    @mcp.tool()
    def replace_text(
        file_path: str,
        old_text: str,
        new_text: str,
        replace_all: bool = False,
    ) -> str:
        """在受限工作区纯文本文件中精准替换指定文本片段（避免整文件覆写；默认要求唯一匹配，或传 replace_all=True）"""
        if not old_text:
            raise ValueError("old_text 不能为空")
        target = _safe_path(file_path)
        _check_ext_allowed(target)
        if not target.exists() or not target.is_file():
            raise FileNotFoundError(f"文件不存在: {file_path}")
        if target.stat().st_size > MAX_FILE_SIZE_BYTES:
            limit_kb = MAX_FILE_SIZE_BYTES // 1024
            raise ValueError(f"安全拦截：原文件超过 {limit_kb} KB 大小限制")

        content = target.read_text(encoding="utf-8")
        occurrences = content.count(old_text)
        if occurrences == 0:
            raise ValueError("未在文件中找到完全匹配的 old_text，未执行修改")
        if occurrences > 1 and not replace_all:
            raise ValueError(
                f"找到 {occurrences} 处匹配的 old_text，请提供更多上下文使其唯一，或显式传 replace_all=True"
            )

        updated = content.replace(old_text, new_text) if replace_all else content.replace(old_text, new_text, 1)
        encoded = updated.encode("utf-8")
        if len(encoded) > MAX_FILE_SIZE_BYTES:
            limit_kb = MAX_FILE_SIZE_BYTES // 1024
            raise ValueError(f"安全拦截：替换后文件内容超过 {limit_kb} KB 大小限制")

        target.write_bytes(encoded)
        _touch_edit()
        replaced_count = occurrences if replace_all else 1
        rel = target.relative_to(BASE_DIR).as_posix()
        return f"已替换 {rel} 中的 {replaced_count} 处内容 ({len(encoded)} bytes)"


if "append_file" in ENABLED_TOOLS:

    @mcp.tool()
    def append_file(file_path: str, content: str) -> str:
        """向受限工作区内的纯文本文件末尾追加内容（受后缀白名单与大小限制）"""
        target = _safe_path(file_path)
        _check_ext_allowed(target)
        add_bytes = content.encode("utf-8")
        if target.exists() and target.is_dir():
            raise IsADirectoryError(f"目标是目录而非文件: {file_path}")
        existing_size = target.stat().st_size if target.exists() and target.is_file() else 0
        if existing_size + len(add_bytes) > MAX_FILE_SIZE_BYTES:
            limit_kb = MAX_FILE_SIZE_BYTES // 1024
            raise ValueError(f"安全拦截：追加后文件将超过 {limit_kb} KB 大小限制")
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("ab") as fh:
            fh.write(add_bytes)
        _touch_edit()
        return f"已追加至 {target.relative_to(BASE_DIR).as_posix()} (+{len(add_bytes)} bytes)"


if "make_dir" in ENABLED_TOOLS:

    @mcp.tool()
    def make_dir(sub_dir: str) -> str:
        """在受限工作区内创建子目录"""
        if not sub_dir or not sub_dir.strip():
            raise ValueError("目录路径不能为空")
        target = _safe_path(sub_dir)
        target.mkdir(parents=True, exist_ok=True)
        _touch_edit()
        return f"已创建目录 {target.relative_to(BASE_DIR).as_posix()}"


if "delete_file" in ENABLED_TOOLS:

    @mcp.tool()
    def delete_file(file_path: str) -> str:
        """安全删除受限工作区内的单个文件（默认移入 .mcp_trash 可恢复回收目录）"""
        if not file_path or not file_path.strip():
            raise ValueError("文件路径不能为空")
        target = _safe_path(file_path)
        if target == BASE_DIR:
            raise ValueError("安全拦截：禁止删除工作区根目录")
        # Check extension allowlist BEFORE exists() to prevent existence-probing side channels.
        _check_ext_allowed(target)
        if not target.exists():
            raise FileNotFoundError(f"文件不存在: {file_path}")
        if target.is_dir():
            raise ValueError("安全拦截：delete_file 仅允许删除单个文件，不支持递归删目录")

        rel = target.relative_to(BASE_DIR).as_posix()
        if HARD_DELETE:
            target.unlink()
            _touch_edit()
            return f"已永久删除 {rel}"

        trash_root = BASE_DIR / TRASH_DIR_NAME
        trash_root.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        nonce = secrets.token_hex(3)
        safe_flat = rel.replace("/", "__")
        dest = trash_root / f"{stamp}_{nonce}_{safe_flat}"
        shutil.move(str(target), str(dest))
        _touch_edit()
        return f"已安全移入回收目录 {TRASH_DIR_NAME}/{dest.name}（原路径: {rel}）"


if "run_command" in ENABLED_TOOLS:

    @mcp.tool()
    def run_command(
        argv: list[str],
        sub_dir: str = "",
        timeout_seconds: int = 30,
    ) -> dict[str, Any]:
        """在受限工作区内执行命令（无 shell 解释，防注入；受命令白名单、目录沙盒、超时与输出上限约束）"""
        if not argv or not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise ValueError("argv 必须为非空字符串列表，例如 ['git', 'status']")
        exe_raw = argv[0].strip()
        if not exe_raw:
            raise ValueError("命令名不能为空")

        cwd_target = _safe_path(sub_dir)
        if not cwd_target.exists() or not cwd_target.is_dir():
            raise FileNotFoundError(f"工作目录不存在: {sub_dir}")

        if not ALLOW_ANY_CMD:
            if "/" in exe_raw or "\\" in exe_raw:
                raise ValueError("安全拦截：白名单模式下禁止指定带路径的可执行文件，请直接传命令名")
            exe_norm = exe_raw.lower()
            if exe_norm.endswith(".exe"):
                exe_norm = exe_norm[:-4]
            if exe_norm not in CMD_ALLOWLIST:
                raise ValueError(
                    f"安全拦截：命令 '{exe_raw}' 不在允许白名单中（允许: {', '.join(sorted(CMD_ALLOWLIST))}）"
                )
        elif "/" in exe_raw or "\\" in exe_raw:
            exe_path = Path(exe_raw)
            if not exe_path.is_absolute():
                _safe_path(exe_raw)

        resolved_exe = shutil.which(exe_raw)
        if not resolved_exe and (Path(exe_raw).exists()):
            resolved_exe = str(Path(exe_raw).resolve())
        if not resolved_exe:
            raise FileNotFoundError(f"未找到可执行命令: {exe_raw}")

        timeout = max(1, min(int(timeout_seconds), CMD_MAX_TIMEOUT_SECONDS))
        child_env = {k: v for k, v in os.environ.items() if k not in _SENSITIVE_CHILD_ENV_KEYS}

        _touch_edit()
        try:
            proc = subprocess.run(
                [resolved_exe, *argv[1:]],
                cwd=str(cwd_target),
                env=child_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                shell=False,
                check=False,
            )
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
            truncated = False
            if len(stdout) > CMD_MAX_OUTPUT_CHARS:
                stdout = stdout[:CMD_MAX_OUTPUT_CHARS] + "\n...[stdout truncated]"
                truncated = True
            if len(stderr) > CMD_MAX_OUTPUT_CHARS:
                stderr = stderr[:CMD_MAX_OUTPUT_CHARS] + "\n...[stderr truncated]"
                truncated = True
            _touch_edit()
            return {
                "exit_code": proc.returncode,
                "cwd": cwd_target.relative_to(BASE_DIR).as_posix() if cwd_target != BASE_DIR else ".",
                "stdout": stdout,
                "stderr": stderr,
                "truncated": truncated,
            }
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(f"命令执行超过 {timeout} 秒已终止") from exc


class IdleActivityMiddleware:
    """Pure ASGI middleware that tracks activity ONLY on the exact secret MCP endpoint path."""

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


def _workspace_fingerprint() -> tuple[int, float]:
    """Bounded lightweight snapshot of non-hidden workspace files for edit detection."""
    count = 0
    max_mtime = 0.0
    try:
        for root, dirs, files in os.walk(BASE_DIR):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in HEAVY_SKIP_DIRS]
            for name in files:
                if name.startswith("."):
                    continue
                p = Path(root) / name
                try:
                    st = p.stat()
                    count += 1
                    if st.st_mtime > max_mtime:
                        max_mtime = st.st_mtime
                except OSError:
                    continue
                if count >= MAX_FINGERPRINT_FILES:
                    return count, max_mtime
    except OSError:
        pass
    return count, max_mtime


def _cleanup_on_shutdown() -> None:
    """Tear down associated tunnel process, this instance's Tailscale Funnel port, and state.json."""
    state_file_raw = os.getenv("MCP_STATE_FILE", "").strip()
    if state_file_raw:
        sf = Path(state_file_raw)
        if sf.exists():
            try:
                state = json.loads(sf.read_text(encoding="utf-8"))
                tunnel_pid = state.get("tunnel_pid")
                if isinstance(tunnel_pid, int) and tunnel_pid > 0:
                    kill_pid(tunnel_pid)
            except Exception:
                pass
            try:
                sf.unlink()
            except OSError:
                pass

    ts_bin = os.getenv("MCP_TTL_TAILSCALE_BIN", "").strip()
    if ts_bin:
        ts_port = os.getenv("MCP_TTL_TAILSCALE_HTTPS_PORT", "443").strip() or "443"
        ts_exe = ts_bin if Path(ts_bin).exists() else shutil.which("tailscale")
        if ts_exe:
            try:
                subprocess.run(
                    [ts_exe, "funnel", f"--https={ts_port}", "off"],
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
            except Exception:
                pass


def _start_watchdogs(
    idle_seconds: float,
    idle_edit_seconds: float,
    ttl_seconds: float,
    active_window: tuple[int, int] | None,
) -> None:
    if idle_seconds <= 0 and idle_edit_seconds <= 0 and ttl_seconds <= 0 and active_window is None:
        return

    started_at = time.monotonic()
    fast_poll = any(0 < v <= 60 for v in (idle_seconds, idle_edit_seconds, ttl_seconds))
    poll_interval = 1.0 if fast_poll else 10.0
    last_fp = _workspace_fingerprint() if idle_edit_seconds > 0 else None

    def _loop() -> None:
        nonlocal last_fp
        while True:
            time.sleep(poll_interval)
            now = time.monotonic()

            if active_window is not None and not is_in_active_window(active_window):
                print(
                    "[*] 当前时间已超出允许开启时段 (--active-window)，自动终止服务并清理隧道。",
                    flush=True,
                )
                _cleanup_on_shutdown()
                os._exit(0)

            if idle_edit_seconds > 0:
                cur_fp = _workspace_fingerprint()
                if cur_fp != last_fp:
                    last_fp = cur_fp
                    _ACTIVITY_STATE["last_edit"] = now
                if (now - _ACTIVITY_STATE["last_edit"]) >= idle_edit_seconds:
                    print(
                        f"[*] 工作区已连续 {idle_edit_seconds:.0f} 秒无编辑变化，触发无编辑自动终止并清理隧道。",
                        flush=True,
                    )
                    _cleanup_on_shutdown()
                    os._exit(0)

            if idle_seconds > 0 and (now - _ACTIVITY_STATE["last_access"]) >= idle_seconds:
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

    active_window_raw = os.getenv("MCP_ACTIVE_WINDOW", "").strip()
    active_window = parse_active_window(active_window_raw)
    if active_window is not None and not is_in_active_window(active_window):
        print(
            f"当前时间 ({datetime.now().strftime('%H:%M')}) 不在开启时段 ({active_window_raw}) 内，拒绝启动。",
            file=sys.stderr,
            flush=True,
        )
        sys.exit(3)

    port = int(os.getenv("MCP_PORT", "8000"))
    secret_path = _validate_secret_path(os.getenv("MCP_SECRET_PATH", ""))

    idle_sec_override = os.getenv("MCP_IDLE_TIMEOUT_SECONDS", "").strip()
    if idle_sec_override:
        idle_seconds = max(0.0, float(idle_sec_override))
    else:
        idle_seconds = max(0.0, float(os.getenv("MCP_IDLE_TIMEOUT_MINUTES", "30")) * 60.0)

    idle_edit_override = os.getenv("MCP_IDLE_EDIT_TIMEOUT_SECONDS", "").strip()
    if idle_edit_override:
        idle_edit_seconds = max(0.0, float(idle_edit_override))
    else:
        idle_edit_seconds = max(0.0, float(os.getenv("MCP_IDLE_EDIT_TIMEOUT_MINUTES", "0")) * 60.0)

    ttl_seconds = max(0.0, float(os.getenv("MCP_TTL_MINUTES", "240")) * 60.0)

    _ACTIVITY_STATE["last_access"] = time.monotonic()
    _ACTIVITY_STATE["last_edit"] = time.monotonic()
    _start_watchdogs(idle_seconds, idle_edit_seconds, ttl_seconds, active_window)

    local_url = f"http://{host}:{port}{secret_path}"
    print("=" * 60, flush=True)
    print(f"[*] 服务名称:       {SERVER_NAME} (permissions={''.join(sorted(PERMISSIONS))})", flush=True)
    print(f"[*] 受限工作区目录: {BASE_DIR}", flush=True)
    print(f"[*] 开放工具:       {', '.join(ENABLED_TOOLS)}", flush=True)
    print(f"[*] 允许后缀白名单: {', '.join(sorted(ALLOWED_EXTENSIONS))}", flush=True)
    if "run_command" in ENABLED_TOOLS:
        cmd_policy = "任意命令 (ALLOW_ANY_CMD)" if ALLOW_ANY_CMD else f"白名单: {', '.join(sorted(CMD_ALLOWLIST))}"
        print(f"[*] 命令执行策略:   {cmd_policy} (max_timeout={CMD_MAX_TIMEOUT_SECONDS}s)", flush=True)
    print(f"[*] 本地监听地址:   {local_url}", flush=True)
    print(f"[*] HTTP 会话模式:  {'stateless (防 404 断连)' if STATELESS_HTTP else 'stateful'}", flush=True)
    print(f"[*] 允许开启时段:   {active_window_raw or '不限'}", flush=True)
    print(
        f"[*] 无访问自动终止: {idle_seconds / 60:.1f} 分钟" if idle_seconds > 0 else "[*] 无访问自动终止: 已关闭",
        flush=True,
    )
    print(
        f"[*] 无编辑自动终止: {idle_edit_seconds / 60:.1f} 分钟"
        if idle_edit_seconds > 0
        else "[*] 无编辑自动终止: 已关闭",
        flush=True,
    )
    print(
        f"[*] 最长运行 TTL:   {ttl_seconds / 60:.1f} 分钟" if ttl_seconds > 0 else "[*] 最长运行 TTL:   已关闭",
        flush=True,
    )
    print(f"MCP_READY_URL={local_url}", flush=True)
    print("=" * 60, flush=True)

    app = mcp.http_app(
        path=secret_path,
        transport="streamable-http",
        stateless_http=STATELESS_HTTP,
        session_idle_timeout=None,
        middleware=[
            Middleware(
                IdleActivityMiddleware,
                secret_path=secret_path,
                on_activity=_touch_access,
            )
        ],
    )
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
