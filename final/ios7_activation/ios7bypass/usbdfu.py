"""DFU / Recovery 模式的 USB 传输层（纯 Python：pyusb + libusb）。

协议细节与 libirecovery 保持一致：

  * 命令（recovery）：control 0x40/0，数据为命令字符串 + NUL
  * Recovery 传文件：control 0x41/0 起始，然后 bulk 写 EP 0x04（0x8000 一块，
    长度是 512 整数倍时补一个 ZLP）
  * DFU 传文件：control 0x21/1，wValue=包序号，每包后 DFU_GETSTATUS 等到 5，
    最后一包追加 ``dfu_xbuf`` + CRC32

Windows 上 libusb 需要设备绑定 WinUSB / libusbK / UsbDk 才能打开 DFU 设备；
没装驱动时这里会给出明确提示，而不会假装成功。
"""

from __future__ import annotations

import os
import struct
import time

from .util import Log

APPLE_VID = 0x05AC
DFU_PRODUCT = 0x1227
WTF_PRODUCT = 0x1222
RECOVERY_PRODUCTS = (0x1281, 0x1282, 0x1283)

DFU_XBUF = bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xAC, 0x05, 0x00, 0x01, 0x55, 0x46, 0x44, 0x10])
MAX_PACKET = 0x800
RECOVERY_PACKET = 0x8000
TIMEOUT = 5000


class UsbError(Exception):
    pass


def libusb_path() -> str | None:
    """优先项目内置的 libusb，其次系统里已有的。"""
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidates = [
        os.path.join(here, "vendor", "libusb", "libusb-1.0.dll"),
        os.path.join(here, "vendor", "libusb", "libusb-1.0.so"),
        os.path.join(here, "vendor", "libusb", "libusb-1.0.dylib"),
    ]
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate
    return None


def backend():
    try:
        import usb.backend.libusb1 as libusb1
    except ImportError as exc:  # pragma: no cover
        raise UsbError("缺少 pyusb（项目 vendor/pyusb 应已自包含）") from exc
    path = libusb_path()
    if path:
        return libusb1.get_backend(find_library=lambda _name: path)
    return libusb1.get_backend()


def _appleusb():
    """Apple 官方 USB 驱动路径（Windows）。驱动不在时返回 None。"""
    try:
        from . import appleusb
    except Exception:  # noqa: BLE001
        return None
    return appleusb


def available() -> tuple[bool, str]:
    """能不能用 libusb 打开 USB 设备（决定能否走全 Python 引导）。"""
    try:
        import usb.core  # noqa: F401
    except ImportError as exc:
        return False, f"缺少 pyusb：{exc}"
    try:
        be = backend()
    except UsbError as exc:
        return False, str(exc)
    if be is None:
        return False, "libusb 后端加载失败（vendor/libusb 缺 DLL？）"
    return True, f"libusb 可用（{libusb_path() or '系统库'}）"


def apple_available() -> tuple[bool, str]:
    """Apple 官方驱动是否可用（优先于 libusb 使用）。"""
    mod = _appleusb()
    if mod is None:
        return False, "Apple USB 驱动模块不可用"
    try:
        if mod.find_device_path(DFU_PRODUCT):
            return True, "Apple Mobile Device USB 驱动可用"
    except Exception as exc:  # noqa: BLE001
        return False, f"检测 Apple USB 驱动失败：{exc}"
    return False, "未找到 Apple 官方 USB 驱动接口"


def _find(product: int, timeout: float = 5.0, backend_obj=None):
    import usb.core

    be = backend_obj or backend()
    deadline = time.time() + timeout
    while time.time() < deadline:
        device = usb.core.find(idVendor=APPLE_VID, idProduct=product, backend=be)
        if device is not None:
            return device
        time.sleep(0.2)
    return None


def describe(device) -> str:
    try:
        return str(device.serial_number or "")
    except Exception:  # noqa: BLE001
        return ""


def list_apple() -> list[dict]:
    """枚举 libusb 能看到的 Apple USB 设备（能列出通常说明驱动可用）。"""
    mod = _appleusb()
    found = []
    if mod is not None:
        for pid in (DFU_PRODUCT,) + RECOVERY_PRODUCTS:
            try:
                dev = mod.open_device(pid)
            except Exception:  # noqa: BLE001
                continue
            found.append({"pid": pid, "serial": describe(dev), "driver": "apple"})
            dev.close()
    import usb.core

    be = backend()
    for device in usb.core.find(find_all=True, idVendor=APPLE_VID, backend=be):
        found.append({"pid": int(device.idProduct), "serial": describe(device),
                      "driver": "libusb"})
    return found


def probe_dfu(timeout: float = 4.0) -> tuple[str, str]:
    """探测 DFU 设备能否被 libusb 真正打开。

    返回 (状态, 描述)：状态为 ok / driver_needed / none。
    能枚举但打不开（Apple 驱动占用）时返回 driver_needed。
    """
    mod = _appleusb()
    if mod is not None:
        try:
            path = mod.find_device_path(DFU_PRODUCT)
        except Exception:  # noqa: BLE001
            path = None
        if path:
            try:
                device = mod.AppleUsbDevice(path)
                serial = device.serial_number
                device.close()
                return ("ok", "Apple USB 驱动可用" + (f"（{serial}）" if serial else ""))
            except Exception as exc:  # noqa: BLE001
                return ("driver_needed", f"Apple USB 设备打开失败：{exc}")

    import usb.core

    be = backend()
    deadline = time.time() + timeout
    while time.time() < deadline:
        device = usb.core.find(idVendor=APPLE_VID, idProduct=DFU_PRODUCT, backend=be)
        if device is None:
            time.sleep(0.3)
            continue
        try:
            device.set_configuration()  # 触发 libusb_open + 打开接口
        except NotImplementedError:
            return ("driver_needed", "检测到 05AC:1227，但 libusb 打不开：本机请把它切到"
                                     " 2017 旧版 Apple 驱动（oem112.inf，界面“切换 2017 Apple 驱动”）")
        except Exception as exc:  # noqa: BLE001
            return ("driver_needed", f"DFU 设备打开失败：{exc}")
        # 打开成功。序列号只是锦上添花；设备处于特殊状态（如刚被 exploit 中断）时
        # 字符串描述符可能读不到，但设备仍可正常通信，不能据此误判成驱动问题。
        serial = describe(device)
        return ("ok", "DFU 设备可被 libusb 打开" + (f"（{serial}）" if serial else ""))
    return ("none", "未检测到 DFU 设备（05AC:1227）")


def wait_dfu(timeout: float = 30.0, prefer_libusb: bool = False) -> "DFUDevice":
    """等待 DFU 设备。prefer_libusb=True 时优先用 WinUSB/libusb 打开。

    现代 Apple 驱动（usbaapl64 1.67）无法中止进行中的控制传输，limera1n 的
    触发点只存在于 libusb/WinUSB 路径；当 DFU 同时还能被 Apple 驱动打开时
    （Zadig 只绑了其中一个接口），必须显式选 libusb。
    """
    mod = _appleusb()
    deadline = time.time() + timeout
    while time.time() < deadline:
        if prefer_libusb:
            device = _find(DFU_PRODUCT, 0.5)
            if device is not None:
                try:
                    # 确认 libusb 真能打开/占用接口；只被 Apple 驱动占着时
                    # find() 仍会返回设备，但后续控制传输会立刻失败。
                    device.set_configuration()
                except Exception:  # noqa: BLE001
                    device = None
                if device is not None:
                    return DFUDevice(device)
        if mod is not None:
            try:
                return DFUDevice(mod.open_device(DFU_PRODUCT))
            except Exception:  # noqa: BLE001
                pass
            # Apple 设备节点存在但暂时打不开（正在重新枚举/驱动切换中）：
            # 继续轮询，不要掉进 libusb 分支（会把 Apple 驱动的设备误报成缺驱动）。
            try:
                if mod.find_device_path(DFU_PRODUCT):
                    time.sleep(0.2)
                    continue
            except Exception:  # noqa: BLE001
                pass
        if not prefer_libusb:
            device = _find(DFU_PRODUCT, 1.0)
            if device is not None:
                try:
                    return DFUDevice(device)
                except Exception:  # noqa: BLE001
                    pass
        time.sleep(0.2)
    raise UsbError(
        "找不到 DFU 设备（05AC:1227）。请确认：\n"
        "  · iPhone 4 处于 DFU 模式（黑屏，电脑无提示音后仍黑屏）；\n"
        "  · USB 线已连好；\n"
        "  · 驱动：本机 05AC:1227 需用 2017 旧版 Apple 驱动（oem112.inf，6.0.9999.69）；\n"
        "    2023 版 Apple 驱动/WinUSB 都不能触发 limera1n（点界面“切换 2017 Apple 驱动”）。")


def wait_recovery(timeout: float = 60.0) -> "RecoveryDevice":
    mod = _appleusb()
    deadline = time.time() + timeout
    while time.time() < deadline:
        # 恢复模式优先走 Apple 驱动（旧版 usbaapl64 支持 0x220195 bulk 写）
        if mod is not None:
            for pid in RECOVERY_PRODUCTS:
                try:
                    return RecoveryDevice(mod.open_device(pid))
                except Exception:  # noqa: BLE001
                    pass
        for product in RECOVERY_PRODUCTS:
            device = _find(product, 0.5)
            if device is not None:
                try:
                    return RecoveryDevice(device)
                except Exception:  # noqa: BLE001
                    pass
        time.sleep(0.5)
    raise UsbError("等待恢复模式（05AC:1281）超时：iBSS 可能没有跑起来")


def recovery_present() -> bool:
    """当前是否已经有设备处于恢复模式（1281/1282/1283）。"""
    mod = _appleusb()
    if mod is not None:
        for pid in RECOVERY_PRODUCTS:
            try:
                if mod.find_device_path(pid):
                    return True
            except Exception:  # noqa: BLE001
                pass
    for pid in RECOVERY_PRODUCTS:
        try:
            if _find(pid, 0.2) is not None:
                return True
        except Exception:  # noqa: BLE001
            pass
    return False


def recovery_address() -> int | None:
    """libusb 视角下恢复模式设备的 USB 地址（用于判断重新枚举）。"""
    try:
        import usb.core

        be = backend()
        for product in RECOVERY_PRODUCTS:
            device = usb.core.find(idVendor=APPLE_VID, idProduct=product, backend=be)
            if device is not None:
                return int(device.address)
    except Exception:  # noqa: BLE001
        pass
    return None


def _crc32_update(crc: int, byte: int) -> int:
    """与 libirecovery 的 crc32_step 相同（多项式 0xEDB88320，初值 0xFFFFFFFF）。"""
    crc ^= byte
    for _ in range(8):
        crc = (crc >> 1) ^ (0xEDB88320 if crc & 1 else 0)
    return crc & 0xFFFFFFFF


class _DeviceBase:
    def __init__(self, device):
        self.device = device
        try:
            device.set_configuration()
        except NotImplementedError as exc:
            raise UsbError(
                "libusb 打不开 Apple 的 DFU 驱动（需要 WinUSB/libusbK）。\n"
                "本机流程请用 2017 旧版 Apple 驱动（点界面“切换 2017 Apple 驱动”）。") from exc
        except Exception:  # noqa: BLE001  已配置好时会报错，忽略
            pass
        try:
            import usb.util
            usb.util.claim_interface(device, 0)
        except Exception:  # noqa: BLE001
            pass

    def ctrl(self, request_type: int, request: int, value: int, index: int,
             data=None, timeout: int = TIMEOUT):
        try:
            return self.device.ctrl_transfer(request_type, request, value, index, data, timeout)
        except Exception as exc:  # noqa: BLE001
            raise UsbError(f"USB 控制传输失败：{exc}") from exc

    def close(self) -> None:
        closer = getattr(self.device, "close", None)
        if callable(closer):
            try:
                closer()
            except Exception:  # noqa: BLE001
                pass
            return
        try:
            import usb.util
            usb.util.dispose_resources(self.device)
        except Exception:  # noqa: BLE001
            pass


class DFUDevice(_DeviceBase):
    def serial(self) -> str:
        """尽量读出序列号（里面带 CPID/SRTG/PWND 信息）；读不出返回空串。"""
        value = ""
        try:
            value = getattr(self.device, "serial_number", "") or ""
        except Exception:  # noqa: BLE001
            value = ""
        if not value:
            try:
                import usb.util
                index = getattr(self.device, "iSerialNumber", 0)
                if index:
                    value = usb.util.get_string(self.device, index) or ""
            except Exception:  # noqa: BLE001
                value = ""
        return value or ""

    def status(self) -> int:
        data = self.ctrl(0xA1, 3, 0, 0, 6)
        return data[4] if len(data) >= 6 else 0

    def _wait_status(self, want: int = 5, tries: int = 20) -> None:
        state = self.status()
        for _ in range(tries):
            if state == want:
                return
            time.sleep(0.2)
            state = self.status()
        raise UsbError(f"DFU 状态异常：期望 {want}，实际 {state}")

    def send_buffer(self, data: bytes, log: Log | None = None, label: str = "文件") -> None:
        """按 libirecovery 的 DFU 规则上传（整段 CRC + 最后一包追加 xbuf/CRC）。"""
        # 和 libirecovery 一样，先确认设备处于 DFU IDLE(2)；异常状态给出可操作提示
        try:
            state_data = self.ctrl(0xA1, 5, 0, 0, 1)
            state = int(state_data[0]) if len(state_data) else -1
        except UsbError as exc:
            raise UsbError(f"读取 DFU 状态失败（GETSTATE）：{exc}") from exc
        if state == 8:  # dfuMANIFEST-WAIT-RESET
            try:
                self.ctrl(0x21, 6, 0, 0, b"")  # DFU_ABORT
            except UsbError:
                pass
            try:
                state_data = self.ctrl(0xA1, 5, 0, 0, 1)
                state = int(state_data[0]) if len(state_data) else -1
            except UsbError:
                state = -1
            if state not in (2, -1):
                raise UsbError("DFU 处于 WAIT RESET 状态（上一次上传未收尾），已发送 ABORT；请重试本步")
        if state == 10:  # dfuERROR
            try:
                self.ctrl(0x21, 4, 0, 0, b"")  # DFU_CLRSTATUS
            except UsbError:
                pass
            try:
                state_data = self.ctrl(0xA1, 5, 0, 0, 1)
                state = int(state_data[0]) if len(state_data) else -1
            except UsbError:
                state = -1
            if state not in (2, -1):
                raise UsbError("DFU 处于 ERROR 状态，已发送 CLRSTATUS；请重试本步")
        if state in (5, 6, 7):
            # limera1n 之后 payload 常把状态留在 dfuDNLOAD-IDLE(5)。
            # 必须发一次 DFU_ABORT 回到 IDLE(2)，否则第一个 DNLOAD 会变成状态 10。
            try:
                self.ctrl(0x21, 6, 0, 0, b"")  # DFU_ABORT
            except UsbError:
                pass
            try:
                state_data = self.ctrl(0xA1, 5, 0, 0, 1)
                state = int(state_data[0]) if len(state_data) else -1
            except UsbError:
                state = -1
        if state not in (2, -1):
            try:
                self.ctrl(0x21, 6, 0, 0, b"")  # DFU_ABORT
            except UsbError:
                pass
            raise UsbError(f"DFU 状态异常（{state}），已发送 ABORT；请重试本步")

        total = len(data)
        packets = (total + MAX_PACKET - 1) // MAX_PACKET or 1
        last = total % MAX_PACKET or MAX_PACKET
        crc = 0xFFFFFFFF
        for index in range(packets):
            offset = index * MAX_PACKET
            size = last if index + 1 == packets else MAX_PACKET
            chunk = data[offset:offset + size]
            # CRC 覆盖整段数据的每一个字节（不是只有最后一包！）
            for byte in chunk:
                crc = _crc32_update(crc, byte)
            split = False
            if index + 1 == packets:
                for byte in DFU_XBUF:
                    crc = _crc32_update(crc, byte)
                tail = DFU_XBUF + struct.pack("<I", crc)
                payload = chunk + tail
                if len(payload) > MAX_PACKET:
                    split = True
            else:
                payload = chunk
            if split:
                transferred = self.ctrl(0x21, 1, index, 0, chunk)
                if transferred != len(chunk):
                    raise UsbError(f"DFU 上传第 {index} 包失败（{transferred}/{len(chunk)}）")
                payload = tail
            transferred = self.ctrl(0x21, 1, index, 0, payload)
            if transferred != len(payload):
                raise UsbError(f"DFU 上传第 {index} 包失败（{transferred}/{len(payload)}）")
            self._wait_status()
            if log and (index % 64 == 0 or index + 1 == packets):
                log.trace(f"{label}: {min(total, offset + size)}/{total} 字节")

        # 通知设备“镜像收完了，启动它”——libirecovery 的
        # IRECV_SEND_OPT_DFU_NOTIFY_FINISH：空 DNLOAD（wValue=包数量），
        # 然后连续读两次状态，最后复位设备。少了这一步，设备会一直停在
        # dfuDNLOAD-IDLE（状态 5），iBSS 不会跑起来。
        if log:
            log.trace(f"{label}: 发送结束通知并启动镜像")
        self.ctrl(0x21, 1, packets, 0, b"")
        for _ in range(2):
            try:
                self.status()
            except UsbError:
                break
        self.reset()

    def reset(self) -> None:
        try:
            self.device.reset()
        except Exception:  # noqa: BLE001
            pass


class RecoveryDevice(_DeviceBase):
    def send_command(self, command: str, breq: int = 0) -> None:
        payload = command.encode("ascii", "replace") + b"\x00"
        transferred = self.ctrl(0x40, breq, 0, 0, payload)
        if transferred != len(payload):
            raise UsbError(f"发送命令失败：{command}")

    def send_file(self, data: bytes, log: Log | None = None, label: str = "文件") -> None:
        packet_size = RECOVERY_PACKET  # 0x8000，与新版 libirecovery 一致
        self.ctrl(0x41, 0, 0, 0, b"")
        total = len(data)
        offset = 0
        while offset < total:
            chunk = data[offset:offset + packet_size]
            written = self.device.write(0x04, chunk, TIMEOUT)
            if written != len(chunk):
                raise UsbError(f"recovery 上传失败（{written}/{len(chunk)}）")
            offset += len(chunk)
            step = packet_size * (32 if packet_size >= 0x8000 else 128)
            if log and (offset % step < packet_size or offset == total):
                log.trace(f"{label}: {offset}/{total} 字节")
        if total % 512 == 0:
            try:
                self.device.write(0x04, b"", TIMEOUT)  # ZLP
            except Exception:  # noqa: BLE001
                pass
