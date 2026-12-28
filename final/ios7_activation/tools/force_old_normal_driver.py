"""把正常模式（05AC:1297）的 iPhone 4 切到 2017 旧版 usbaapl64 驱动（oem112.inf）。

2023 版 Apple 驱动的 appleusb.inf 只有 1297&MI_01 的 AppleUsbMux 条目；iPhone 4
正常模式的 usbmux 接口是 MI_00（class ff/50/43），需要旧版 usbaapl64 的整设备匹配
（INF 里有 USB\\VID_05ac&PID_1297）。2023 驱动下该接口安装失败（CM_PROB_FAILED_INSTALL），
Apple Mobile Device Service 看不到设备，usbmux/SSH 隧道起不来。

只动 1297，不动 DFU 1227 和恢复 1281。需要管理员权限。
"""

from __future__ import annotations

import ctypes
import os
import sys
from ctypes import wintypes

HWIDS = [
    r"USB\VID_05AC&PID_1297",
    r"USB\VID_05AC&PID_1297&REV_0000",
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
