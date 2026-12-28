"""诊断脚本：控制台逐步打印 USB 状态变化，定位 limera1n → iBSS → iBEC 的卡点。

用法：把设备留在 DFU，然后运行本脚本。它会：
  1. 等待 DFU；
  2. limera1n（libpois0n 的完整 0x800 写 + 0x21,2 触发）；
  3. 发 iBSS，并持续观察 USB 模式/地址变化（是否重新枚举）；
  4. 出现恢复模式后发 iBEC，再观察 40 秒；
  5. 尝试传 ramdisk + 5 秒后发 ramdisk 命令，打印控制传输结果。
"""

from __future__ import annotations

import os
import sys
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "vendor")):
    if path not in sys.path:
        sys.path.insert(0, path)

from ios7bypass import boot, limera1n, usbdfu  # noqa: E402
from ios7bypass.util import Log  # noqa: E402

WORK = os.path.join(ROOT, "work")
PREPARED = {
    "ibss": os.path.join(WORK, "iBSS.pwned"),
    "ibec": os.path.join(WORK, "iBEC.pwned"),
    "ramdisk": os.path.join(WORK, "ramdisk.pwned"),
    "devicetree": os.path.join(WORK, "DeviceTree.n90ap.img3"),
    "kernelcache": os.path.join(WORK, "kernelcache.pwned"),
}


def usb_state() -> str:
    """当前 libusb 视角的 Apple 设备模式 + USB 地址（用于判断重新枚举）。"""
    try:
        import usb.core

        be = usbdfu.backend()
        parts = []
        for device in usb.core.find(find_all=True, idVendor=0x05AC, backend=be):
            parts.append(f"{device.idProduct:04x}@{device.address}")
        return ",".join(parts) or "none"
    except Exception as exc:  # noqa: BLE001
        return f"err:{exc}"


def watch(log, seconds: float, label: str) -> list[str]:
    """观察 USB 状态变化，返回变化序列。"""
    changes: list[str] = []
    last = usb_state()
    log.info(f"[观察 {label}] 初始: {last}")
    deadline = time.time() + seconds
    while time.time() < deadline:
        state = usb_state()
        if state != last:
            changes.append(f"{state}")
            log.info(f"[观察 {label}] {time.strftime('%H:%M:%S')} {state}")
            last = state
        time.sleep(0.5)
    return changes


def main() -> int:
    log = Log()
    print("把 iPhone 留在 DFU（不要动），脚本会开始…", flush=True)
    dfu = usbdfu.wait_dfu(timeout=600)
    log.success(f"DFU 就绪：{dfu.serial()}")
    dfu.close()
    try:
        limera1n.pwn(log=log)
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        return 1
    watch(log, 2, "limera1n后")

    d = usbdfu.wait_dfu(timeout=10)
    with open(PREPARED["ibss"], "rb") as fp:
        d.send_buffer(fp.read(), log=log, label="iBSS")
    d.close()
    watch(log, 45, "iBSS后")

    try:
        rec = usbdfu.wait_recovery(timeout=20)
    except Exception as exc:  # noqa: BLE001
        log.error(f"等不到恢复模式：{exc}")
        return 2
    log.success(f"恢复模式已就绪，地址观察：{usb_state()}")

    with open(PREPARED["ibec"], "rb") as fp:
        rec.send_file(fp.read(), log=log, label="iBEC")
    rec.close()
    watch(log, 45, "iBEC后")

    # 再试 ramdisk + 5 秒 + 命令
    try:
        rec = usbdfu.wait_recovery(timeout=10)
        with open(PREPARED["ramdisk"], "rb") as fp:
            rec.send_file(fp.read(), log=log, label="ramdisk")
        log.info("已发 ramdisk，等 5 秒后发 ramdisk 命令")
        time.sleep(5)
        rec.send_command("ramdisk")
        log.success("ramdisk 命令成功！")
        rec.close()
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
