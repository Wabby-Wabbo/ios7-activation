"""干净对照：全新 limera1n → iBSS 恢复模式 → 上传 IPSW 里**原版签名 iBEC**。

如果原版 iBEC 能让设备重新枚举（地址变化/短暂消失再出现），说明恢复模式
传输协议没问题，问题在 iBEC 重打包/补丁；如果没有任何反应，说明恢复模式
上传本身没送达或设备不在 iBSS 恢复模式。
"""

from __future__ import annotations

import os
import sys
import time
import traceback
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "vendor")):
    if path not in sys.path:
        sys.path.insert(0, path)

from ios7bypass import limera1n, usbdfu  # noqa: E402
from ios7bypass.util import Log  # noqa: E402

IPSW = r"C:\Users\admin\iPhone3,1_7.0.4_11B554a_Restore.ipsw"
WORK = os.path.join(ROOT, "work")


def usb_state() -> str:
    try:
        import usb.core

        be = usbdfu.backend()
        parts = []
        for device in usb.core.find(find_all=True, idVendor=0x05AC, backend=be):
            parts.append(f"{device.idProduct:04x}@{device.address}")
        return ",".join(parts) or "none"
    except Exception as exc:  # noqa: BLE001
        return f"err:{exc}"


def watch(log, seconds: float, label: str) -> None:
    last = usb_state()
    log.info(f"[{label}] 起始 {last}")
    deadline = time.time() + seconds
    while time.time() < deadline:
        state = usb_state()
        if state != last:
            log.info(f"[{label}] {time.strftime('%H:%M:%S')} {state}")
            last = state
        time.sleep(0.5)


def main() -> int:
    log = Log()
    print("把手机留在 DFU（不要动）…", flush=True)
    d = usbdfu.wait_dfu(timeout=600)
    log.success(f"DFU 就绪：{d.serial()}")
    d.close()
    try:
        limera1n.pwn(log=log)
        d = usbdfu.wait_dfu(timeout=10)
        with open(os.path.join(WORK, "iBSS.pwned"), "rb") as fp:
            d.send_buffer(fp.read(), log=log, label="iBSS")
        d.close()
        rec = usbdfu.wait_recovery(timeout=60)
        log.success(f"恢复模式（iBSS）：{usb_state()}")
        z = zipfile.ZipFile(IPSW)
        name = [n for n in z.namelist() if "iBEC.n90ap" in n][0]
        ibec = z.read(name)
        rec.send_file(ibec, log=log, label="iBEC(原版签名)")
        rec.close()
        log.info("原版 iBEC 已发完，观察 30 秒是否重新枚举…")
        watch(log, 30, "iBEC后")
        # 之后顺手再试 ramdisk（用我们重打包的），看命令反应
        rec = usbdfu.wait_recovery(timeout=10)
        with open(os.path.join(WORK, "ramdisk.pwned"), "rb") as fp:
            rec.send_file(fp.read(), log=log, label="ramdisk")
        time.sleep(5)
        rec.send_command("ramdisk")
        log.success("ramdisk 命令成功！")
        rec.close()
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
