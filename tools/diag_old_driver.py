"""诊断：旧版 Apple 驱动（2017，oem112.inf）下控制传输的行为。

现代 2023 驱动（1.67）会把 0x2200A0 控制传输同步完成，CancelIo 无法中止，
limera1n 的“数据阶段中途取消”触发点不存在。这里检查 2017 旧驱动下
DeviceIoControl / WaitForSingleObject / GetOverlappedResult 到底怎么走、
0x800 写要多久、能否被取消。
"""

from __future__ import annotations

import ctypes
import os
import sys
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "vendor")):
    if path not in sys.path:
        sys.path.insert(0, path)

from ios7bypass import appleusb, device, usbdfu  # noqa: E402
from ios7bypass.util import Log  # noqa: E402


def main() -> int:
    log = Log()
    print("把手机留在 DFU（旧版 Apple 驱动）…", flush=True)
    path = None
    deadline = time.time() + 600
    while time.time() < deadline:
        path = appleusb.find_device_path(0x1227)
        if path:
            break
        time.sleep(0.5)
    if not path:
        print("没有找到 Apple 驱动的 DFU 设备（05AC:1227）", flush=True)
        return 1
    print("DFU 接口路径：", path, flush=True)
    print("设备模式：", device.detect_mode()[0], flush=True)
    dev = appleusb.open_device(0x1227)
    appleusb._DEBUG = True
    try:
        for label, args in (
            ("GETSTATE", (0xA1, 5, 0, 0, 1, 3000)),
            ("GETSTATUS", (0xA1, 3, 0, 0, 6, 3000)),
        ):
            started = time.time()
            try:
                result = dev.ctrl_transfer(args[0], args[1], args[2], args[3], args[4], args[5])
                print(f"{label}: ok {result!r} ({time.time() - started:.3f}s)", flush=True)
            except Exception as exc:  # noqa: BLE001
                print(f"{label}: ERR {type(exc).__name__}: {exc} ({time.time() - started:.3f}s)",
                      flush=True)
        # 关键测量：0x800 写到底什么时候完成（轮询 GetOverlappedResult，
        # 不等事件——旧驱动的完成事件不按预期触发）。
        import struct
        from ctypes import wintypes

        payload = b"\xCC" * 0x800
        packet = struct.pack("<BBHHH", 0x21, 1, 0, 0, len(payload)) + payload
        buf = ctypes.create_string_buffer(packet, len(packet))
        event = dev.kernel32.CreateEventW(None, True, False, None)
        overlapped = appleusb.OVERLAPPED()
        overlapped.hEvent = event
        count = wintypes.DWORD(0)
        started = time.time()
        ok = dev.kernel32.DeviceIoControl(
            dev.handle, appleusb.IOCTL_CONTROL, buf, len(packet), buf, len(packet),
            None, ctypes.byref(overlapped))
        err = ctypes.get_last_error()
        print(f"0x800 write: DeviceIoControl={bool(ok)} err={err}", flush=True)
        done_at = None
        if not ok and err == appleusb.ERROR_IO_PENDING:
            while time.time() - started < 2.0:
                done = dev.kernel32.GetOverlappedResult(
                    dev.handle, ctypes.byref(overlapped), ctypes.byref(count), False)
                if done:
                    done_at = time.time() - started
                    break
                time.sleep(0.0002)
        print(f"0x800 write: completed_at={done_at} count={count.value} "
              f"elapsed={time.time() - started:.3f}s", flush=True)
        if done_at is None:
            dev.kernel32.CancelIo(dev.handle)
        dev.kernel32.CloseHandle(event)
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        return 1
    finally:
        appleusb._DEBUG = False
        dev.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
