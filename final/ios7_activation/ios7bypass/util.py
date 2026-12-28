"""日志、字节工具、子进程封装（仅标准库）。"""

from __future__ import annotations

import os
import subprocess
import sys
import time


class Log:
    """带颜色/级别的最简日志器；与 jar 的 gui.MessageStyle 对应。"""

    COLORS = {
        "trace": "\033[90m",
        "normal": "\033[0m",
        "important": "\033[1;36m",
        "success": "\033[1;32m",
        "warn": "\033[1;33m",
        "error": "\033[1;31m",
    }

    def __init__(self, stream=None, color: bool | None = None):
        self.stream = stream or sys.stdout
        if color is None:
            color = bool(getattr(self.stream, "isatty", lambda: False)())
            if os.name == "nt":
                # Windows 10+ 控制台默认支持 ANSI；不主动探测版本
                color = True
        self.color = color
        self.indent = 0
        self._start = time.time()

    def _emit(self, style: str, text: str) -> None:
        prefix = "  " * self.indent
        stamp = f"[{time.time() - self._start:7.2f}s] "
        line = f"{stamp}{prefix}{text}"
        if self.color:
            line = f"{self.COLORS.get(style, '')}{line}\033[0m"
        try:
            print(line, file=self.stream, flush=True)
        except UnicodeEncodeError:
            print(line.encode("utf-8", "replace").decode("utf-8"), file=self.stream, flush=True)

    def trace(self, text: str) -> None:
        self._emit("trace", text)

    def info(self, text: str) -> None:
        self._emit("normal", text)

    def important(self, text: str) -> None:
        self._emit("important", text)

    def success(self, text: str) -> None:
        self._emit("success", "OK  " + text)

    def warn(self, text: str) -> None:
        self._emit("warn", "WARN " + text)

    def error(self, text: str) -> None:
        self._emit("error", "ERR  " + text)


def hex_to_bytes(text: str) -> bytes:
    """'00 2D 7E' / '002D7E' / '0x00,0x2D' -> bytes。"""
    cleaned = text.replace("0x", " ").replace(",", " ").replace("\\x", " ")
    cleaned = " ".join(cleaned.split())
    if " " in cleaned:
        return bytes(int(part, 16) for part in cleaned.split())
    if len(cleaned) % 2:
        raise ValueError(f"十六进制字符串长度为奇数: {text!r}")
    return bytes.fromhex(cleaned)


def bytes_to_hex(data: bytes) -> str:
    return " ".join(f"{b:02x}" for b in data)


def human_size(size: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if abs(size) < 1024.0 or unit == "GiB":
            return f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} GiB"


def run(cmd, *, check: bool = False, timeout: float | None = None, capture: bool = True) -> subprocess.CompletedProcess:
    """执行外部命令（仅用于 ssh.exe/scp.exe 等可选后端）。"""
    kwargs = dict(timeout=timeout, text=True)
    if capture:
        kwargs.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return subprocess.run(cmd, check=check, **kwargs)


def ensure_parent(path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)


def read_file(path: str) -> bytes:
    with open(path, "rb") as fp:
        return fp.read()


def write_file(path: str, data: bytes) -> None:
    ensure_parent(path)
    with open(path, "wb") as fp:
        fp.write(data)
