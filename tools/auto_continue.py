"""等 DFU 设备恢复后，自动跑完：limera1n → SSH ramdisk → 跳激活 → 重启。

这是本次调试用的自动化入口，走的步骤与 GUI “自动执行”相同：

  1. 等待 DFU 设备恢复（拔插后重新进入 DFU）；
  2. limera1n pwn（同步实现，Windows 可用）；
  3. 上传 iBSS，等恢复模式，上传 ramdisk / DeviceTree / kernelcache，bootx；
  4. 等 2022 端口，SSH 登录（root/alpine）；
  5. mount.sh → 删除 Setup.app → 改 MobileGestalt → 校验 → 重启。

用法（在项目根目录）：

    python tools/auto_continue.py

环境变量 WAIT_SECONDS 控制等待设备恢复的最长秒数（默认 1800）。
"""

from __future__ import annotations

import os
import sys
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
VENDOR = os.path.join(ROOT, "vendor")
if VENDOR not in sys.path:
    sys.path.insert(0, VENDOR)

from ios7bypass import boot, hacktivate, ssh, usbdfu  # noqa: E402
from ios7bypass.util import Log  # noqa: E402

WAIT_SECONDS = int(os.environ.get("WAIT_SECONDS", "1800"))
WORK = os.path.join(ROOT, "work")
PREPARED = {
    "ibss": os.path.join(WORK, "iBSS.pwned"),
    "ibec": os.path.join(WORK, "iBEC.pwned"),
    "kernelcache": os.path.join(WORK, "kernelcache.pwned"),
    "ramdisk": os.path.join(WORK, "ramdisk.pwned"),
    "devicetree": os.path.join(WORK, "DeviceTree.n90ap.img3"),
    "manifest": os.path.join(WORK, "manifest"),
}


def healthy_serial() -> str:
    """DFU 设备能正常读序列号才算恢复（卡住时字符串描述符会超时）。"""
    try:
        device = usbdfu.wait_dfu(timeout=1)
    except Exception:  # noqa: BLE001
        return ""
    try:
        serial = device.serial()
    finally:
        device.close()
    if "CPID:" in serial or "PWND:[" in serial:
        return serial
    return ""


def main() -> int:
    log = Log()
    missing = [path for path in PREPARED.values() if not os.path.isfile(path)]
    if missing:
        print("缺少引导文件，请先在 GUI 里执行第 2 步生成：", flush=True)
        for path in missing:
            print("  " + path, flush=True)
        return 2

    print(f"等待 DFU 设备恢复（最多 {WAIT_SECONDS} 秒）...", flush=True)
    deadline = time.time() + WAIT_SECONDS
    serial = ""
    while time.time() < deadline:
        serial = healthy_serial()
        if serial:
            print("检测到 DFU 设备：" + serial, flush=True)
            break
        time.sleep(2)
    if not serial:
        print("等待 DFU 设备超时。请确认设备已重新进入 DFU 模式。", flush=True)
        return 3

    transport = None
    try:
        boot.boot(PREPARED, log, local_port=2022, device_port=22, timeout=300)
        transport = ssh.wait_for_ssh("127.0.0.1", 2022, "root", "alpine",
                                     timeout=120, log=log)
        hacktivate.hacktivate(transport, do_reboot=True, log=log)
        print("ALL DONE：已删除 Setup.app、写入 MobileGestalt、并已重启。", flush=True)
        return 0
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        return 1
    finally:
        if transport is not None:
            try:
                transport.close()
            except Exception:  # noqa: BLE001
                pass


if __name__ == "__main__":
    sys.exit(main())
