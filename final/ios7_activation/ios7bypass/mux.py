"""usbmux 客户端 + 本机端口转发（替代 jar 里的 mux_redux.dll）。

iPhone 4 的 SSH 跑在设备的 22 端口上，通过 USB 复用（usbmux）访问。
Windows 下由 Apple Mobile Device Service 在 127.0.0.1:27015 提供 usbmux；
Linux/macOS 下是 /var/run/usbmuxd 套接字。jar 用 mux_redux 打开
127.0.0.1:2022 → 设备 22 的隧道，这里用标准库重写了同样的东西。

协议：现代 usbmuxd（Windows 上 2023 年的 Apple Mobile Device Service 实测）
要求 16 字节头 ``<length, version=1, message=8, tag>``，后面跟 XML plist；
老的四字节长度头会被直接重置连接。
"""

from __future__ import annotations

import os
import plistlib
import socket
import struct
import threading


class MuxError(Exception):
    pass


def default_address() -> str:
    if os.name == "nt":
        return "tcp:127.0.0.1:27015"
    for path in ("/var/run/usbmuxd", "/run/usbmuxd"):
        if os.path.exists(path):
            return "unix:" + path
    return "tcp:127.0.0.1:27015"


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise MuxError("usbmux 连接被关闭")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class UsbmuxClient:
    """一个 usbmux 连接；``connect_device_port`` 之后就是裸 TCP 隧道。"""

    def __init__(self, address: str | None = None, timeout: float = 10.0):
        self.address = address or default_address()
        self._tag = 1
        kind, _, rest = self.address.partition(":")
        if kind == "unix":
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect(rest)
        else:
            host, _, port = rest.rpartition(":")
            sock = socket.create_connection((host or "127.0.0.1", int(port)), timeout=timeout)
            sock.settimeout(None)
        self.sock = sock

    # ------------------------------------------------------------------ 消息
    def _send(self, message: dict) -> None:
        payload = plistlib.dumps(message, fmt=plistlib.FMT_XML)
        header = struct.pack("<IIII", 16 + len(payload), 1, 8, self._tag)
        self._tag += 1
        self.sock.sendall(header + payload)

    def _recv(self) -> dict:
        length, _version, message, _tag = struct.unpack("<IIII", _recv_exact(self.sock, 16))
        payload = _recv_exact(self.sock, max(0, length - 16))
        if message == 8:  # plist
            return plistlib.loads(payload)
        if message == 1:  # result：4 字节无符号数
            (number,) = struct.unpack("<I", payload[:4])
            return {"MessageType": "Result", "Number": number}
        raise MuxError(f"usbmux 未知消息类型 {message}")

    # ------------------------------------------------------------------ API
    def list_devices(self) -> list[dict]:
        self._send({"MessageType": "ListDevices", "ClientVersionString": "ios7bypass", "ProgName": "ios7bypass"})
        reply = self._recv()
        if reply.get("MessageType") not in ("Attached", "Result", None):
            raise MuxError(f"usbmux 返回异常: {reply}")
        devices = reply.get("DeviceList") or []
        return [dict(dev) for dev in devices
                if isinstance(dev, dict)
                and (dev.get("MessageType") == "Attached" or "DeviceID" in dev)]

    def connect_device_port(self, device_id: int, device_port: int) -> None:
        # PortNumber 必须是网络字节序（大端）整数
        self._send({
            "MessageType": "Connect",
            "ClientVersionString": "ios7bypass",
            "ProgName": "ios7bypass",
            "DeviceID": device_id,
            "PortNumber": socket.htons(device_port),
        })
        reply = self._recv()
        if reply.get("MessageType") != "Result":
            raise MuxError(f"usbmux Connect 返回异常: {reply}")
        if reply.get("Number") != 0:
            raise MuxError(f"usbmux Connect 失败: {reply}")

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def list_devices(address: str | None = None) -> list[dict]:
    client = UsbmuxClient(address)
    try:
        return client.list_devices()
    finally:
        client.close()


def wait_for_device(timeout: float = 60.0, address: str | None = None) -> dict | None:
    import time

    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            devices = list_devices(address)
        except (MuxError, OSError):
            devices = []
        if devices:
            return devices[0]
        time.sleep(1.0)
    return None


class PortForwarder:
    """把 <bind>:<local_port> 转发到设备的 <device_port>（默认 22）。"""

    def __init__(self, local_port: int = 2022, device_port: int = 22, *,
                 bind: str = "127.0.0.1", device_id: int | None = None,
                 address: str | None = None):
        self.local_port = local_port
        self.device_port = device_port
        self.bind = bind
        self.device_id = device_id
        self.address = address
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    def _resolve_device_id(self) -> int:
        if self.device_id is not None:
            return int(self.device_id)
        client = UsbmuxClient(self.address)
        try:
            devices = client.list_devices()
        finally:
            client.close()
        if not devices:
            raise MuxError("没有找到通过 usbmux 连接的设备")
        return int(devices[0]["DeviceID"])

    def _handle_client(self, client_sock: socket.socket) -> None:
        mux = None
        try:
            mux = UsbmuxClient(self.address)
            device_id = self._device_id
            if device_id is None:
                # 设备可能还在启动、尚未出现在 usbmux 里；每次连接时再解析
                device_id = self._resolve_device_id()
            mux.connect_device_port(device_id, self.device_port)
            upstream = mux.sock

            def pump(src, dst):
                try:
                    while not self._stop.is_set():
                        data = src.recv(65536)
                        if not data:
                            break
                        dst.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t1 = threading.Thread(target=pump, args=(client_sock, upstream), daemon=True)
            t2 = threading.Thread(target=pump, args=(upstream, client_sock), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except Exception:
            pass
        finally:
            if mux:
                mux.close()
            try:
                client_sock.close()
            except OSError:
                pass

    def start(self) -> int:
        # 不在这里强制要求设备已注册：kernel 刚 bootx 时 usbmux 里可能还看不到设备，
        # 先起监听，等真正有 SSH 连接时再解析 DeviceID，由 wait_for_ssh 负责重试。
        self._device_id = self.device_id
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.bind, self.local_port))
        server.listen(8)
        server.settimeout(1.0)
        self._server = server

        def accept_loop():
            while not self._stop.is_set():
                try:
                    client, _addr = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=self._handle_client, args=(client,), daemon=True).start()

        self._thread = threading.Thread(target=accept_loop, name="mux-forward", daemon=True)
        self._thread.start()
        return self.local_port

    def stop(self) -> None:
        self._stop.set()
        if self._server:
            try:
                self._server.close()
            except OSError:
                pass

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc_info):
        self.stop()
