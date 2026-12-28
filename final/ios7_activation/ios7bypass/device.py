r"""检测 iPhone 当前的 USB 模式（DFU / Recovery / WTF / 正常）。

Windows 下用 PowerShell 的 CIM 查询 USB\VID_05AC* 设备，不依赖 pyusb /
libusb / 驱动，只读查询，不会碰设备。
"""

from __future__ import annotations

import base64
import os
import re
import subprocess

APPLE_VID = "05AC"

# 常见 PID → 模式（来自 libimobiledevice / iPhone Wiki）
MODES = {
    0x1227: "DFU",
    0x1222: "WTF",
    0x1281: "Recovery",
    0x1282: "Recovery",
    0x1283: "Recovery",
}


def _powershell(script: str) -> str:
    """用 -EncodedCommand 执行 PowerShell，避免中文/引号问题。"""
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
        creationflags=0x08000000 if os.name == "nt" else 0,
        text=True, encoding="utf-8", errors="replace",
    )
    return (proc.stdout or "") + (proc.stderr or "")


def list_apple_usb() -> list[dict]:
    """返回 [{'pid': 0x1227, 'mode': 'DFU', 'device_id': 'USB\\VID_05AC&PID_1227\\...'}]"""
    if os.name != "nt":
        return []
    script = (
        "Get-CimInstance Win32_PnPEntity | "
        "Where-Object { $_.DeviceID -like 'USB\\VID_05AC*' } | "
        "ForEach-Object { $_.DeviceID }"
    )
    output = _powershell(script)
    found = []
    for line in output.splitlines():
        line = line.strip()
        match = re.search(r"VID_05AC&PID_([0-9A-Fa-f]{4})", line)
        if not match:
            continue
        pid = int(match.group(1), 16)
        found.append({"pid": pid, "mode": classify(pid), "device_id": line})
    return found


def classify(pid: int) -> str:
    if pid in MODES:
        return MODES[pid]
    if 0x1290 <= pid < 0x1300:
        return "Normal"
    return f"Unknown(0x{pid:04X})"


def detect_mode() -> tuple[str | None, list[dict]]:
    """返回（最重要的模式, 全部 Apple USB 设备）。优先级：DFU > WTF > Recovery > Normal。"""
    devices = list_apple_usb()
    if not devices:
        return None, []
    for wanted in ("DFU", "WTF", "Recovery", "Normal"):
        for dev in devices:
            if dev["mode"] == wanted:
                return wanted, devices
    return devices[0]["mode"], devices


def is_dfu() -> bool:
    mode, _ = detect_mode()
    return mode == "DFU"


def list_apple_drivers() -> list[dict]:
    """当前 Apple USB 设备实际绑定的驱动：PID / 模式 / 驱动版本 / INF。

    用来区分这台 Win10 上三个模式需要的不同驱动版本：
      * DFU 1227 / 正常 1297：2017 旧版 usbaapl64（6.0.9999.69，oem112.inf）
      * 恢复 1281：2023 版 appleusb（538.x，oem111.inf）
    """
    if os.name != "nt":
        return []
    script = (
        "Get-CimInstance Win32_PnPSignedDriver | "
        "Where-Object { $_.DeviceID -like 'USB\\VID_05AC*' } | "
        "ForEach-Object { $_.DeviceID + '|' + $_.DriverVersion + '|' + $_.InfName }"
    )
    output = _powershell(script)
    found = []
    for line in output.splitlines():
        parts = [part.strip() for part in line.split("|")]
        if len(parts) < 3 or "VID_05AC" not in parts[0].upper():
            continue
        match = re.search(r"PID_([0-9A-Fa-f]{4})", parts[0])
        if not match:
            continue
        pid = int(match.group(1), 16)
        found.append({
            "pid": pid,
            "mode": classify(pid),
            "device_id": parts[0],
            "driver_version": parts[1],
            "inf": parts[2],
        })
    return found


def driver_expectation(pid: int) -> str | None:
    """该 PID 在这台机器上要用的驱动类别：'old'（2017 usbaapl64）或 'new'（2023 appleusb）。"""
    if pid == 0x1227:
        return "old"   # limera1n 的 10ms 取消只在 2017 旧驱动的 pending 路径上有效
    if pid == 0x1297:
        return "old"   # 旧式 usbmux 接口（MI_00, ff/50/43）只有旧版 usbaapl64 认
    if pid in (0x1281, 0x1282, 0x1283):
        return "new"   # 恢复模式用 0x2201B6 bulk IOCTL（2023 驱动）
    return None
