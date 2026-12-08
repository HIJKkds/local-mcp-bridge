"""Shared single-source-of-truth helpers for local-mcp-bridge scripts."""

from __future__ import annotations

import os
import signal
import subprocess
from datetime import datetime
from pathlib import Path

IS_WINDOWS = os.name == "nt"

# Single source of truth: tool_name -> {permission, description}
TOOL_CATALOG: dict[str, dict[str, str]] = {
    "list_files": {"permission": "r", "description": "列出工作区子目录下的文件和文件夹"},
    "read_file": {"permission": "r", "description": "读取白名单后缀的纯文本文件（<=1MB）"},
    "search_text": {"permission": "r", "description": "在白名单纯文本文件中按关键词搜索"},
    "write_file": {"permission": "w", "description": "创建或覆写工作区内的纯文本文件"},
    "append_file": {"permission": "w", "description": "向工作区内的纯文本文件末尾追加内容"},
    "make_dir": {"permission": "w", "description": "在工作区内创建子目录"},
    "delete_file": {"permission": "d", "description": "安全删除单个文件（默认移入 .mcp_trash 回收目录）"},
}


def restrict_file_mode(path: Path) -> None:
    """Restrict sensitive local files (secret.txt, state.json, logs) to owner-only on POSIX."""
    if not IS_WINDOWS and path.exists():
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def restrict_dir_mode(path: Path) -> None:
    """Restrict local state directory to owner-only on POSIX."""
    if not IS_WINDOWS and path.exists():
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def parse_active_window(raw: str) -> tuple[int, int] | None:
    """Parse 'HH:MM-HH:MM' into (start_minute_of_day, end_minute_of_day)."""
    val = raw.strip()
    if not val:
        return None
    parts = val.split("-")
    if len(parts) != 2:
        raise ValueError(f"无效的 --active-window 格式: {val}（应为 HH:MM-HH:MM，如 09:00-22:00）")
    mins: list[int] = []
    for part in parts:
        hm = part.strip().split(":")
        if len(hm) != 2:
            raise ValueError(f"无效的时间格式: {part}（应为 HH:MM）")
        h, m = int(hm[0]), int(hm[1])
        if not (0 <= h <= 23 and 0 <= m <= 59):
            raise ValueError(f"时间超出范围: {part}")
        mins.append(h * 60 + m)
    if mins[0] == mins[1]:
        raise ValueError("--active-window 开始与结束时间不能相同")
    return mins[0], mins[1]


def is_in_active_window(window: tuple[int, int], now: datetime | None = None) -> bool:
    dt = now or datetime.now()
    cur = dt.hour * 60 + dt.minute
    start, end = window
    if start < end:
        return start <= cur < end
    # Overnight window e.g. 22:00-06:00
    return cur >= start or cur < end


def kill_pid(pid: int | None) -> None:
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
