"""从 DFU 到“SSH ramdisk 可用”的引导阶段。

Windows 上 A4 的 bootrom 漏洞注入需要 32 位 iTunes 驱动栈，纯 Python 无法
直接完成（libusb 拿不到 Apple 的 DFU 驱动）。这里复用已经装好的
32 位 JRE + SSH.jar 作为“引导引擎”，脚本负责：

  1. 找到 java / SSH.jar；
  2. 把本地 IPSW 放进 jar 的工作目录（jar 优先用本地文件，避开失效的旧 URL）；
  3. 启动 jar（隐藏控制台），轮询 127.0.0.1:2022，直到 SSH 隧道就绪；
  4. 失败/取消时可以停掉它。
"""

from __future__ import annotations

import glob
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import zipfile

# jar 的 all_keys.plist 里 iPhone4(n90ap) 对应 iOS 7.0.4 的本地文件名
IPSW_NAME = "iPhone3,1_7.0.4_11B554a_Restore.ipsw"
REQUIRED_IPSW_MEMBERS = (
    "Restore.plist",
    "Firmware/dfu/iBSS.n90ap.RELEASE.dfu",
)

CONFIG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.json")


def load_config() -> dict:
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as fp:
            return json.load(fp)
    except Exception:
        return {}


def save_config(data: dict) -> None:
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as fp:
            json.dump(data, fp, ensure_ascii=False, indent=2)
    except Exception:
        pass


def jar_workdir() -> str:
    """jar 的 workingDir()：java.io.tmpdir + ssh_rd。"""
    return os.path.join(tempfile.gettempdir(), "ssh_rd")


def find_java() -> str | None:
    """优先 javaw.exe（无控制台），找不到再 java.exe。"""
    candidates = []
    for name in ("javaw.exe", "java.exe"):
        path = shutil.which(name)
        if path:
            candidates.append(path)
    for pattern in (
        r"C:\Program Files (x86)\Java\jre*\bin\javaw.exe",
        r"C:\Program Files\Java\jre*\bin\javaw.exe",
        r"C:\Program Files (x86)\Java\jdk*\bin\javaw.exe",
        r"C:\Program Files\Java\jdk*\bin\javaw.exe",
    ):
        candidates.extend(sorted(glob.glob(pattern), reverse=True))
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate
    return None


def find_jar() -> str | None:
    """按 配置 → 桌面 → 项目目录 顺序查找 SSH.jar。"""
    config = load_config()
    if config.get("jar") and os.path.isfile(config["jar"]):
        return config["jar"]
    home = os.path.expanduser("~")
    desktop = os.path.join(home, "Desktop")
    candidates = []
    candidates.extend(sorted(glob.glob(os.path.join(desktop, "*", "SSH.jar"))))
    candidates.append(os.path.join(desktop, "SSH.jar"))
    candidates.append(os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "SSH.jar"))
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate
    return None


def validate_ipsw(path: str) -> tuple[bool, str]:
    """确认这是一个包含 iPhone4 引导文件的 IPSW。"""
    if not os.path.isfile(path):
        return False, "文件不存在"
    try:
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
    except Exception as exc:  # noqa: BLE001
        return False, f"不是有效的 zip/IPSW: {exc}"
    missing = [member for member in REQUIRED_IPSW_MEMBERS if member not in names]
    if missing:
        return False, "缺少关键文件: " + ", ".join(missing)
    return True, f"{os.path.getsize(path) / 1048576:.0f} MiB，包含 Restore.plist 与 iBSS"


def staged_ipsw() -> str:
    return os.path.join(jar_workdir(), IPSW_NAME)


def stage_ipsw(src: str) -> str:
    """把 IPSW 复制到 jar 的工作目录，返回目标路径。"""
    ok, message = validate_ipsw(src)
    if not ok:
        raise RuntimeError(f"IPSW 不可用：{message}")
    target = staged_ipsw()
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if os.path.abspath(src) != os.path.abspath(target):
        if os.path.exists(target) and os.path.getsize(target) == os.path.getsize(src):
            return target
        shutil.copy2(src, target)
    return target


def port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


class JarRunner:
    """启动/停止 SSH.jar，并等待它的 2022 隧道。"""

    def __init__(self, jar_path: str, java_path: str, log=None):
        self.jar_path = jar_path
        self.java_path = java_path
        self.log = log
        self.proc: subprocess.Popen | None = None

    def start(self) -> None:
        if self.proc and self.proc.poll() is None:
            return
        cmd = [self.java_path, "-jar", self.jar_path]
        creationflags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
        if self.log:
            self.log.info("启动引导引擎：" + " ".join(cmd))
        self.proc = subprocess.Popen(
            cmd,
            cwd=os.path.dirname(os.path.abspath(self.jar_path)),
            creationflags=creationflags,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def wait_for_tunnel(self, port: int = 2022, timeout: float = 900.0, log=None) -> None:
        deadline = time.time() + timeout
        last_check = 0.0
        while time.time() < deadline:
            if port_open(port):
                return
            now = time.time()
            if now - last_check > 5:
                last_check = now
                if not self.alive():
                    raise RuntimeError(
                        f"SSH.jar 已退出（返回码 {self.proc.returncode if self.proc else '?'}）。"
                        "请检查是否 32 位 Java、jar 窗口是否有报错、是否缺少 IPSW。")
                if log:
                    log.trace(f"等待 {port} 端口…（剩余 {deadline - now:.0f}s）")
            time.sleep(2.0)
        raise RuntimeError(
            f"等待 {port} 端口超时（{timeout:.0f}s）。常见原因：\n"
            "  · jar 找不到/正在下载 IPSW（旧 Apple 地址可能失效，请在界面里选择本地 IPSW）；\n"
            "  · 设备不在 DFU 模式，或 USB 没连好；\n"
            "  · 端口被其它程序占用。")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
