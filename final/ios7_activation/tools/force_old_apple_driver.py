"""把指定 Apple USB 硬件 ID 强制切换到旧版 usbaapl64 驱动（oem112.inf）。

新版 Apple 2023 驱动（oem111）不再支持 limera1n/恢复模式需要的旧 IOCTL
（0x220195 / WriteFile bulk）。旧版 usbaapl64（2017，oem112.inf）支持。
只对 DFU/恢复模式这几个硬件 ID 做强制更新，正常模式（usbmux）不受影响。

需要通过管理员权限运行（脚本自身会调用 newdev.UpdateDriverForPlugAndPlayDevicesW）。
"""

from __future__ import annotations

import ctypes
import os
import sys
from ctypes import wintypes

HWIDS = [
    r"USB\VID_05AC&PID_1227",   # DFU
    r"USB\VID_05AC&PID_1227&REV_0000",
    r"USB\VID_05AC&PID_1281",   # recovery
    r"USB\VID_05AC&PID_1281&REV_0000",
    r"USB\VID_05AC&PID_1282",
    r"USB\VID_05AC&PID_1282&REV_0000",
    r"USB\VID_05AC&PID_1283",
    r"USB\VID_05AC&PID_1283&REV_0000",
]
INF = r"C:\Windows\INF\oem112.inf"   # Apple 2017 usbaapl64
INSTALLFLAG_FORCE = 0x00000001


def main() -> int:
    if not os.path.isfile(INF):
        print("缺少旧版 Apple 驱动 INF：", INF, flush=True)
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
