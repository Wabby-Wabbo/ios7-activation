"""usbmux 客户端 / 端口转发的离线测试（用本地假 usbmux 服务器）。"""

from __future__ import annotations

import os
import plistlib
import socket
import struct
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ios7bypass import mux  # noqa: E402


def _recv_exact(sock, count):
    chunks = []
    while count:
        chunk = sock.recv(count)
        if not chunk:
            raise ConnectionError("closed")
        chunks.append(chunk)
        count -= len(chunk)
    return b"".join(chunks)


class FakeMuxServer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.address = "tcp:127.0.0.1:%d" % self.listener.getsockname()[1]
        self.stop_event = threading.Event()
        self.connected_ports = []

    def run(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            header = _recv_exact(conn, 16)
            length, _version, _kind, tag = struct.unpack("<IIII", header)
            message = plistlib.loads(_recv_exact(conn, length - 16))

            def send_plist(reply):
                data = plistlib.dumps(reply)
                conn.sendall(struct.pack("<IIII", 16 + len(data), 1, 8, tag) + data)

            if message.get("MessageType") == "ListDevices":
                reply = {
                    "MessageType": "Result",
                    "DeviceList": [{"MessageType": "Attached", "DeviceID": 7,
                                    "Properties": {"DeviceName": "iPhone"}}],
                }
                send_plist(reply)
                return
            if message.get("MessageType") == "Connect":
                self.connected_ports.append(message.get("PortNumber"))
                send_plist({"MessageType": "Result", "Number": 0})
                # 之后就是裸 TCP：把收到的数据原样回声
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    conn.sendall(chunk)
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop_event.set()
        try:
            self.listener.close()
        except OSError:
            pass


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class TestUsbmuxClient(unittest.TestCase):
    def setUp(self):
        self.server = FakeMuxServer()
        self.server.start()

    def tearDown(self):
        self.server.close()

    def test_list_devices(self):
        devices = mux.list_devices(self.server.address)
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["DeviceID"], 7)

    def test_connect_sends_network_order_port(self):
        client = mux.UsbmuxClient(self.server.address)
        try:
            client.connect_device_port(7, 22)
        finally:
            client.close()
        self.assertEqual(self.server.connected_ports, [socket.htons(22)])

    def test_port_forwarder_echo(self):
        local_port = _free_port()
        forwarder = mux.PortForwarder(local_port=local_port, device_port=22,
                                      device_id=7, address=self.server.address)
        forwarder.start()
        try:
            sock = socket.create_connection(("127.0.0.1", local_port), timeout=5)
            sock.settimeout(5)
            sock.sendall(b"hello-mux")
            self.assertEqual(sock.recv(64), b"hello-mux")
            sock.close()
        finally:
            forwarder.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
