"""等 DFU 出现 → 命令行把 DFU 切到 WinUSB → 跑 ipwndfu limera1n 标记测试。

用于在当前驱动（旧版 Apple）下需要重新切 WinUSB 的场合；UAC 会弹窗，需要
用户点“是”。随后测试以 1ms 取消的异步 0x800 写尝试触发 limera1n。
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "vendor")):
    if path not in sys.path:
        sys.path.insert(0, path)

from ios7bypass import appleusb, usbdfu  # noqa: E402


def wait_any_dfu(timeout: float = 600.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if appleusb.find_device_path(0x1227) is not None:
            return True
        try:
            if usbdfu._find(0x1227, 0.3) is not None:
                return True
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.5)
    return False


def switch_to_winusb() -> None:
    py = sys.executable
    script = os.path.join(ROOT, "tools", "force_libusb_driver.py")
    log = os.path.join(ROOT, "work", "force_libusb_driver.log")
    arg_line = '/c ""' + py + '" "' + script + '" > "' + log + '" 2>&1"'
    command = ("Start-Process -FilePath 'cmd.exe' -ArgumentList '" + arg_line
               + "' -Verb RunAs -Wait")
    print("切换 DFU 到 WinUSB（若弹出 UAC，请点“是”）...", flush=True)
    subprocess.run(["powershell", "-NoProfile", "-Command", command], check=False)
    print("切换命令已结束。日志：", flush=True)
    try:
        print(open(log, "r", encoding="utf-8", errors="replace").read(), flush=True)
    except OSError:
        pass
    time.sleep(3.0)


def main() -> int:
    print("请把手机进入 DFU；脚本检测到后会切 WinUSB 并自动测试。", flush=True)
    if not wait_any_dfu():
        print("等待 DFU 超时。", flush=True)
        return 2
    switch_to_winusb()
    print("开始 ipwndfu 标记测试...", flush=True)
    env = dict(os.environ)
    env["PYTHONPATH"] = ROOT + os.pathsep + os.path.join(ROOT, "vendor")
    marker = os.path.join(ROOT, "tools", "test_ibss_marker.py")
    return subprocess.run([sys.executable, marker], env=env, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
