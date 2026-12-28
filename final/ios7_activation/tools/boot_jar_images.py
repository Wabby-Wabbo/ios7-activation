"""用 jar 已准备好的 ramdisk/kernelcache 做一次完整验证引导 + 跳激活。

ramdisk 与 kernelcache 暂用 %TEMP%\\ssh_rd 下 SSH.jar 的成品（xpwn 的 LZSS /
HFS 打包），iBSS/iBEC 用我们与 jar 逐字节一致的成品。这样先确认 SSH ramdisk
能起来、跳激活能完成；之后再把我们自己的 HFS/LZSS 打包修到同样可用。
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

from ios7bypass import boot, hacktivate, ssh, usbdfu  # noqa: E402
from ios7bypass.util import Log  # noqa: E402

WORK = os.path.join(ROOT, "work")
JAR_DIR = os.path.join(os.environ.get("TEMP", ""), "ssh_rd", "ipsw_iphone31_11B554a")
PREPARED = {
    "ibss": os.path.join(WORK, "iBSS.pwned"),
    "ibec": os.path.join(WORK, "iBEC.pwned"),
    "kernelcache": os.path.join(JAR_DIR, "kernelcache.release.n90"),
    "ramdisk": os.path.join(JAR_DIR, "058-1056-002.dmg"),
    "devicetree": os.path.join(WORK, "DeviceTree.n90ap.img3"),
    "manifest": os.path.join(WORK, "manifest"),
}


def main() -> int:
    log = Log()
    for key, path in PREPARED.items():
        if not os.path.isfile(path):
            print(f"缺少 {key}: {path}", flush=True)
            return 2
    print("把手机进入 DFU（旧版 Apple 驱动），脚本会自动开始…", flush=True)
    try:
        d = usbdfu.wait_dfu(timeout=900)
        print("检测到 DFU：", d.serial() or "(串号读不到)", flush=True)
        d.close()
    except Exception as exc:  # noqa: BLE001
        print("等待 DFU 超时：", exc, flush=True)
        return 3
    try:
        boot.boot(PREPARED, log, local_port=2022, device_port=22, timeout=300)
        transport = ssh.wait_for_ssh("127.0.0.1", 2022, "root", "alpine",
                                     timeout=120, log=log)
        try:
            summary = hacktivate.hacktivate(transport, do_reboot=True, log=log)
            print("HACKTIVATE OK:", summary, flush=True)
        finally:
            transport.close()
        print("ALL DONE", flush=True)
        return 0
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
