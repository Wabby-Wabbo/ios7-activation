"""诊断：给 iBSS 的恢复模式序列号做一个不改变行为的标记，确认它是否真的被加载。

iBSS 明文里有一处格式串 ``CPID:%04X CPRV:...``（在 0xD51B 附近）。把
``CPID`` 改成 ``XPID`` 后，如果 limera1n + 上传后恢复模式的设备串号显示
``XPID:8930 ...``，就说明运行的是我们上传的 iBSS（进而它的签名检查补丁
生效，应当能接受未签名的 iBEC）；如果仍显示 ``CPID:8930``，说明 payload
没有真正启动我们上传的 iBSS，设备退回 NAND 里的普通 iBSS。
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

from ios7bypass import appleusb, device, img3, ipsw, limera1n, usbdfu  # noqa: E402
from ios7bypass.util import Log  # noqa: E402

WORK = os.path.join(ROOT, "work")


def build_marked() -> str:
    raw = open(os.path.join(WORK, "iBSS.pwned"), "rb").read()
    keys = ipsw.load_keys("n90ap")
    iv, key = ipsw.key_bytes(keys, "iBSSIV"), ipsw.key_bytes(keys, "iBSSKey")
    plain = img3.Img3.parse(img3.decrypt_file(raw, key, iv)).data_tag.data
    index = plain.find(b"CPID:")
    if index < 0:
        raise RuntimeError("iBSS 里没找到 CPID 格式串")
    patched = plain[:index] + b"XPID" + plain[index + 4:]
    marked = img3.replace_data_in_template(patched, raw, key, iv)
    out = os.path.join(WORK, "iBSS.marked")
    with open(out, "wb") as fp:
        fp.write(marked)
    print(f"marked iBSS written: {out} (CPID at 0x{index:X})", flush=True)
    return out


def main() -> int:
    marked = build_marked()
    log = Log()
    print("把手机留在 DFU（不要动）…", flush=True)
    dfu = usbdfu.wait_dfu(timeout=600)
    log.success(f"DFU 就绪：{dfu.serial()}（驱动={type(dfu.device).__name__}）")
    dfu.close()
    try:
        limera1n.pwn(log=log)
        dfu = usbdfu.wait_dfu(timeout=15)
        with open(marked, "rb") as fp:
            dfu.send_buffer(fp.read(), log=log, label="iBSS(marked)")
        dfu.close()
        rec = usbdfu.wait_recovery(timeout=60)
        print("恢复模式设备：", device.detect_mode(), flush=True)
        print("Apple 接口串号：", rec.device.serial_number, flush=True)
        # 再试一次我们重打包的 iBEC + go，观察是否重新枚举
        before = usbdfu.recovery_address()
        with open(os.path.join(WORK, "iBEC.pwned"), "rb") as fp:
            rec.send_file(fp.read(), log=log, label="iBEC(patched)")
        time.sleep(1.0)
        try:
            rec.send_command("go", breq=1)
            print("go sent", flush=True)
        except Exception as exc:  # noqa: BLE001
            print("go err:", type(exc).__name__, exc, flush=True)
        try:
            rec.ctrl(0x21, 1, 0, 0, b"", 5000)
        except Exception as exc:  # noqa: BLE001
            print("0x21,1 err:", type(exc).__name__, flush=True)
        rec.close()
        print("iBEC 前地址:", before, "现在:", usbdfu.recovery_address(), flush=True)
        for _ in range(40):
            time.sleep(0.5)
            state = device.detect_mode()
            if state[0] != "Recovery":
                print("离开恢复模式：", state, flush=True)
            else:
                print("仍在恢复模式：", state[1][0]["device_id"][:90], flush=True)
        print("最终：", device.detect_mode(), flush=True)
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
