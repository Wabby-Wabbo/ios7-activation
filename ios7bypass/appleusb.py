"""Apple Mobile Device USB 驱动的直接访问层（ctypes + SetupAPI + IOCTL）。

Windows 版 libpois0n / greenpois0n / SSH.jar 的 jsyringeapi.dll 并不用
libusb，而是通过 Apple 官方 USB 驱动暴露的设备接口和 IOCTL 通信：

  * 设备接口 GUID（DFU）:  {B8085869-FEB9-404B-8CB1-1E5C14FA8C54}
  * 设备接口 GUID（iBoot）:{ED82A167-D61A-4AF6-9AB6-11E52236C576}
  * 控制传输:               DeviceIoControl(0x2200A0)
  * bulk 写（恢复模式）:     DeviceIoControl(0x220195)
  * 复位设备:               DeviceIoControl(0x22000C)

控制传输是 overlapped I/O：`WaitForSingleObject(event, timeout)` 超时后调用
`CancelIo(handle)`。这正是 limera1n 在 Windows 上能触发漏洞的关键——传输在
设备还在接收数据时被真正中止。用 libusb/WinUSB 时定时器粒度约 15.6ms，做不到。

这个模块是纯 Python（标准库 ctypes），只依赖系统里的 Apple 驱动。
"""

from __future__ import annotations

import ctypes
import struct
import threading
import time
from ctypes import wintypes

APPLE_VID = 0x05AC
DFU_PID = 0x1227
RECOVERY_PIDS = (0x1281, 0x1282, 0x1283)

IOCTL_CONTROL = 0x2200A0
IOCTL_BULK_WRITE = 0x2201B6
IOCTL_RESET = 0x22000C
ERROR_IO_PENDING = 997
_DEBUG = False

GUID_DEVINTERFACE_DFU = "{B8085869-FEB9-404B-8CB1-1E5C14FA8C54}"
GUID_DEVINTERFACE_IBOOT = "{ED82A167-D61A-4AF6-9AB6-11E52236C576}"

DIGCF_PRESENT = 0x02
DIGCF_DEVICEINTERFACE = 0x10
ERROR_INSUFFICIENT_BUFFER = 122
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x1
FILE_SHARE_WRITE = 0x2
OPEN_EXISTING = 3
FILE_FLAG_OVERLAPPED = 0x40000000
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 258
INFINITE = 0xFFFFFFFF


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("InterfaceClassGuid", GUID),
        ("Flags", wintypes.DWORD),
        ("Reserved", ctypes.c_size_t),
    ]


class OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


class AppleUsbError(Exception):
    pass


def _guid(value: str) -> GUID:
    guid = GUID()
    ole32 = ctypes.WinDLL("ole32")
    ole32.CLSIDFromString.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(GUID)]
    ole32.CLSIDFromString.restype = ctypes.c_long   # HRESULT
    result = ole32.CLSIDFromString(value, ctypes.byref(guid))
    if result != 0:
        raise AppleUsbError(f"无效 GUID：{value}")
    return guid


def _setupapi():
    api = ctypes.WinDLL("setupapi")
    api.SetupDiGetClassDevsW.argtypes = [
        ctypes.POINTER(GUID), wintypes.LPCWSTR, wintypes.HWND, wintypes.DWORD]
    api.SetupDiGetClassDevsW.restype = wintypes.HANDLE
    api.SetupDiEnumDeviceInterfaces.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(GUID),
        wintypes.DWORD, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA)]
    api.SetupDiEnumDeviceInterfaces.restype = wintypes.BOOL
    api.SetupDiGetDeviceInterfaceDetailW.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p]
    api.SetupDiGetDeviceInterfaceDetailW.restype = wintypes.BOOL
    api.SetupDiDestroyDeviceInfoList.argtypes = [wintypes.HANDLE]
    api.SetupDiDestroyDeviceInfoList.restype = wintypes.BOOL
    return api


def _kernel32():
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    api.CreateFileW.restype = wintypes.HANDLE
    api.CloseHandle.argtypes = [wintypes.HANDLE]
    api.CloseHandle.restype = wintypes.BOOL
    api.CreateEventW.argtypes = [
        ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    api.CreateEventW.restype = wintypes.HANDLE
    api.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    api.WaitForSingleObject.restype = wintypes.DWORD
    api.GetOverlappedResult.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(OVERLAPPED),
        ctypes.POINTER(wintypes.DWORD), wintypes.BOOL]
    api.GetOverlappedResult.restype = wintypes.BOOL
    api.DeviceIoControl.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(OVERLAPPED)]
    api.DeviceIoControl.restype = wintypes.BOOL
    api.CancelIo.argtypes = [wintypes.HANDLE]
    api.CancelIo.restype = wintypes.BOOL
    api.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    api.CancelIoEx.restype = wintypes.BOOL
    api.WriteFile.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    api.WriteFile.restype = wintypes.BOOL
    return api


def _detail_struct_size() -> int:
    # SP_DEVICE_INTERFACE_DETAIL_DATA_W：DWORD + WCHAR[]，64 位下 sizeof 为 8
    return 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6


def enumerate_paths(guid: str) -> list[str]:
    """列出某个设备接口 GUID 下所有设备的路径。"""
    api = _setupapi()
    guid_obj = _guid(guid)
    hdev = api.SetupDiGetClassDevsW(
        ctypes.byref(guid_obj), None, None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
    if not hdev or hdev == wintypes.HANDLE(-1).value:
        return []
    paths: list[str] = []
    index = 0
    try:
        while True:
            did = SP_DEVICE_INTERFACE_DATA()
            did.cbSize = ctypes.sizeof(SP_DEVICE_INTERFACE_DATA)
            if not api.SetupDiEnumDeviceInterfaces(
                    hdev, None, ctypes.byref(guid_obj), index, ctypes.byref(did)):
                break
            index += 1
            required = wintypes.DWORD(0)
            api.SetupDiGetDeviceInterfaceDetailW(
                hdev, ctypes.byref(did), None, 0, ctypes.byref(required), None)
            if required.value == 0:
                continue
            buf = ctypes.create_string_buffer(required.value)
            ctypes.memset(buf, 0, required.value)
            struct_size = _detail_struct_size()
            ctypes.c_uint32.from_buffer(buf).value = struct_size
            if not api.SetupDiGetDeviceInterfaceDetailW(
                    hdev, ctypes.byref(did), buf, required.value,
                    ctypes.byref(required), None):
                continue
            # cbSize 在 64 位下是 8（尾部填充），但 DevicePath 始终紧跟在 DWORD 之后（偏移 4）
            path = ctypes.wstring_at(ctypes.addressof(buf) + 4)
            if path:
                paths.append(path)
    finally:
        api.SetupDiDestroyDeviceInfoList(hdev)
    return paths


def find_device_path(pid: int) -> str | None:
    """按 VID/PID 找设备路径。

    DFU 用 DFU 接口 GUID；恢复模式要用 IBOOT(ED82A167) 的 mi_00 接口，
    不能拿 DFU GUID 下的 mi_01（Apple USB Mux）——那个打不开也发不了文件。
    """
    if pid == DFU_PID:
        guids = (GUID_DEVINTERFACE_DFU,)
    else:
        guids = (GUID_DEVINTERFACE_IBOOT, GUID_DEVINTERFACE_DFU)
    for guid in guids:
        for path in enumerate_paths(guid):
            low = path.lower()
            if f"vid_05ac&pid_{pid:04x}" in low:
                return path
    return None


def available() -> bool:
    try:
        return find_device_path(DFU_PID) is not None
    except Exception:  # noqa: BLE001
        return False


class AppleUsbDevice:
    """模拟 pyusb Device 的最小接口，供 usbdfu 直接复用。"""

    def __init__(self, path: str, sync: bool = False):
        self.path = path
        self.sync = False
        self.kernel32 = _kernel32()
        flags = FILE_FLAG_OVERLAPPED
        self.handle = self.kernel32.CreateFileW(
            path, GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING,
            flags, None)
        if not self.handle or self.handle == INVALID_HANDLE_VALUE:
            raise AppleUsbError(f"打开 Apple USB 设备失败：{path}")
        self.idVendor = APPLE_VID
        self.idProduct = self._pid_from_path()

    def _pid_from_path(self) -> int:
        low = self.path.lower()
        marker = "pid_"
        idx = low.find(marker)
        if idx < 0:
            return 0
        try:
            return int(low[idx + len(marker):idx + len(marker) + 4], 16)
        except ValueError:
            return 0

    # ------------------------------------------------------------------ 基础
    def set_configuration(self) -> None:
        """Apple 驱动自己处理配置，无需显式调用。"""

    def close(self) -> None:
        try:
            if self.handle and self.handle != INVALID_HANDLE_VALUE:
                self.kernel32.CloseHandle(self.handle)
        except Exception:  # noqa: BLE001
            pass
        self.handle = None

    def reset(self) -> None:
        count = wintypes.DWORD(0)
        self.kernel32.DeviceIoControl(
            self.handle, IOCTL_RESET, None, 0, None, 0,
            ctypes.byref(count), None)

    # ------------------------------------------------------------------ 传输
    def _ioctl(self, code: int, in_buf, in_size: int, out_buf, out_size: int,
               timeout: int = 5000):
        """与新版 libirecovery 的 win32_device_io_control 相同的 overlapped 调用。"""
        event = self.kernel32.CreateEventW(None, True, False, None)
        if not event:
            return False, 0
        overlapped = OVERLAPPED()
        overlapped.hEvent = event
        count = wintypes.DWORD(0)
        try:
            started = time.time()
            ok = self.kernel32.DeviceIoControl(
                self.handle, code, in_buf, in_size, out_buf, out_size,
                None, ctypes.byref(overlapped))
            error = ctypes.get_last_error()
            if _DEBUG:
                print(f"  ioctl 0x{code:X} ret={bool(ok)} err={error} "
                      f"dt={(time.time() - started) * 1000:.1f}ms", flush=True)
            if ok:
                ok = self.kernel32.GetOverlappedResult(
                    self.handle, ctypes.byref(overlapped), ctypes.byref(count), False)
            elif error == ERROR_IO_PENDING:
                wait = self.kernel32.WaitForSingleObject(event, max(int(timeout), 1))
                if _DEBUG:
                    print(f"    wait={wait} dt={(time.time() - started) * 1000:.1f}ms",
                          flush=True)
                if wait != WAIT_OBJECT_0:
                    self.kernel32.CancelIo(self.handle)
                    # 取消后只再等 1 秒；无论如何都不无限阻塞。
                    # 之前 bWait=TRUE 在驱动不完成取消的 IRP 时会永久挂住。
                    self.kernel32.WaitForSingleObject(event, 1000)
                ok = self.kernel32.GetOverlappedResult(
                    self.handle, ctypes.byref(overlapped), ctypes.byref(count), False)
                if _DEBUG:
                    print(f"    getoverlapped={bool(ok)} count={count.value}", flush=True)
            else:
                ok = False
            return bool(ok), int(count.value)
        finally:
            self.kernel32.CloseHandle(event)

    def ctrl_transfer(self, request_type: int, request: int, value: int,
                      index: int, data=None, timeout: int = 5000):
        """与 pyusb 的 ctrl_transfer 行为一致：OUT 返回写入字节数，IN 返回字节数组。"""
        if isinstance(data, int):
            data_in = b""
            wlength = data
        else:
            data_in = bytes(data or b"")
            wlength = len(data_in)
        header = struct.pack("<BBHHH", request_type, request, value, index, wlength)
        packet_in = header + (data_in if (request_type < 0x80) else b"")
        # libirecovery 的 win32_device_io_control 把同一个缓冲区同时作为输入和输出
        # （in_size = out_size = 8 + wLength）。旧版 Apple 驱动会把 IN 响应的数据
        # 写回这个缓冲区；用两个独立缓冲区时，旧驱动只返回 8 字节头、没有数据。
        total = 8 + wlength
        packet = ctypes.create_string_buffer(packet_in, max(total, 1))
        ok, count = self._ioctl(IOCTL_CONTROL, packet, total, packet, total, timeout)
        if not ok:
            raise AppleUsbError(f"控制传输失败（{ctypes.get_last_error()}）")
        if request_type & 0x80:
            n = max(0, min(count - 8, wlength))
            return list(packet.raw[8:8 + n])
        return wlength

    def write(self, endpoint: int, data: bytes, timeout: int | None = None) -> int:
        """恢复模式的 bulk 写：现代 Apple 驱动的 IOCTL 是 0x2201B6（只支持 EP 0x04）。"""
        if endpoint != 0x04:
            raise AppleUsbError(f"不支持的 bulk 端点：{endpoint:#x}")
        payload = ctypes.create_string_buffer(bytes(data), max(len(data), 1))
        ok, count = self._ioctl(IOCTL_BULK_WRITE, payload, len(data),
                                payload, len(data),
                                timeout if timeout else 5000)
        if not ok:
            raise AppleUsbError(
                f"bulk 写失败（0x2201B6，错误 {ctypes.get_last_error()}）")
        return count

    def ctrl_transfer_abort_after(self, request_type: int, request: int, value: int,
                                  index: int, data, delay_ms: int = 10,
                                  timeout: int = 2000):
        """在工作线程发控制传输，并在 delay_ms 后从本线程 CancelIoEx 中止它。

        现代 Apple 驱动的 DeviceIoControl(0x2200A0) 会**同步阻塞**到整次传输
        完成（实测 0x800 写约 30ms），所以原来“10ms 超时后 GetOverlappedResult”
        根本走不到 pending/cancel 分支，limera1n 的“数据阶段中途取消”触发点
        从未发生。CancelIoEx 可以取消别的线程发出的 I/O，才能在数据阶段真正
        中止传输。

        返回 (canceled, ok, count, out_buf)。
        """
        if isinstance(data, int):
            data_in = b""
            wlength = data
        else:
            data_in = bytes(data or b"")
            wlength = len(data_in)
        header = struct.pack("<BBHHH", request_type, request, value, index, wlength)
        packet_in = header + (data_in if request_type < 0x80 else b"")
        packet = ctypes.create_string_buffer(packet_in, max(len(packet_in), 1))
        out_buf = ctypes.create_string_buffer(max(wlength + 8, 1))
        box: dict = {}

        def worker() -> None:
            try:
                ok, count = self._ioctl(IOCTL_CONTROL, packet, len(packet_in),
                                        out_buf, wlength + 8, timeout)
                box["ok"] = ok
                box["count"] = count
            except Exception as exc:  # noqa: BLE001
                box["error"] = exc

        thread = threading.Thread(target=worker, name="appleusb-ctrl", daemon=True)
        thread.start()
        time.sleep(max(int(delay_ms), 1) / 1000.0)
        canceled = bool(self.kernel32.CancelIoEx(self.handle, None))
        thread.join(timeout / 1000.0 + 1.0)
        return canceled, bool(box.get("ok")), int(box.get("count", 0)), out_buf

    def read(self, endpoint: int, size: int, timeout: int | None = None) -> bytes:
        raise AppleUsbError("Apple 驱动路径不支持 bulk 读")

    # ------------------------------------------------------------------ 序列号
    @property
    def serial_number(self) -> str:
        data = self.ctrl_transfer(0x80, 6, 0x0300 | 3, 0, 255, 1000)
        if not data or len(data) < 2:
            return ""
        length = data[0]
        if length > len(data):
            length = len(data)
        text = bytes(data[2:length])
        try:
            return text.decode("utf-16-le", "replace").rstrip("\x00")
        except Exception:  # noqa: BLE001
            return ""


def open_device(pid: int) -> AppleUsbDevice:
    path = find_device_path(pid)
    if not path:
        raise AppleUsbError(f"没有找到 Apple 设备（VID 05AC / PID {pid:04X}）")
    # 所有模式都用 overlapped 句柄（和新版 libirecovery 一致）：控制传输靠
    # 超时 + CancelIo 中止（limera1n 需要），bulk 写也走同一套 IOCTL 超时逻辑。
    return AppleUsbDevice(path)
