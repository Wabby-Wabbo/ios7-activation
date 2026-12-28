"""把 05AC:1227（DFU）切换到 libwdi/Zadig 的 WinUSB 驱动（oem157.inf）。

旧版 2017 Apple 驱动的控制传输在这台 Win10 上完成事件不触发/IN 数据丢失，
新版 2023 Apple 驱动又无法取消传输；limera1n 的异步取消只能在 WinUSB/libusb
下做，所以 DFU 临时切回 WinUSB。恢复模式 1281 保持 Apple 驱动不动。

需要管理员权限（UpdateDriverForPlugAndPlayDevicesW）。
"""

from __future__ import annotations

import ctypes
import os
import sys
from ctypes import wintypes

HWIDS = [
    r"USB\VID_05AC&PID_1227",
    r"USB\VID_05AC&PID_1227&REV_0000",
]
INF = r"C:\Windows\INF\oem157.inf"   # libwdi WinUSB for Apple Mobile Device (DFU Mode)
INSTALLFLAG_FORCE = 0x00000001


def main() -> int:
    if not os.path.isfile(INF):
        print("缺少 WinUSB INF：", INF, flush=True)
        return 2
    newdev = ctypes.WinDLL("newdev", use_last_error=True)
    newdev.UpdateDriverForPlugAndPlayDevicesW.argtypes = [
        wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR,
        wintypes.DWORD, ctypes.POINTER(wintypes.BOOL)]
    newdev.UpdateDriverForPlugAndPlayDevicesW.restype = wintypes.BOOL
    rc = 0
    for hwid in HWIDS:
        reboot = wintypes.BOOL(False)
        ok = newdev.UpdateDriverForPlugAndPlayDevicesW(
            None, hwid, INF, INSTALLFLAG_FORCE, ctypes.byref(reboot))
        err = 0 if ok else ctypes.get_last_error()
        print(f"{hwid}: ok={bool(ok)} err={err} reboot={bool(reboot.value)}", flush=True)
        if not ok:
            rc = 1
    return rc


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print("ERR", type(exc).__name__, exc, flush=True)
        sys.exit(1)
