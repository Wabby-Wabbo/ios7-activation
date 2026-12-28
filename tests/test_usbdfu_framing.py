"""USB 传输层的协议构造测试（不需要真机）。"""

from __future__ import annotations

import os
import sys
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ios7bypass import usbdfu  # noqa: E402


class FakeDevice:
    def __init__(self):
        self.ctrl_calls = []
        self.bulk_writes = []

    def ctrl_transfer(self, request_type, request, value, index, data=None, timeout=None):
        payload = bytes(data) if data is not None else b""
        self.ctrl_calls.append((request_type, request, value, index, payload))
        if request_type == 0xA1 and request == 5:      # GETSTATE
            return [2]
        if request_type == 0xA1 and request == 3:      # GETSTATUS
            return [0, 0, 0, 0, 5, 0]
        return len(payload)

    def write(self, endpoint, data, timeout=None):
        self.bulk_writes.append((endpoint, len(data)))
        return len(data)

    def set_configuration(self):
        return None

    def reset(self):
        return None


class TestCrc(unittest.TestCase):
    def test_matches_zlib(self):
        data = b"limera1n iBSS test payload"
        value = 0xFFFFFFFF
        for byte in data:
            value = usbdfu._crc32_update(value, byte)
        # libirecovery 的 crc32_step 不做最终异或，等价于 zlib 结果再取反
        expected = zlib.crc32(data) ^ 0xFFFFFFFF
        self.assertEqual(value, expected)


class TestRecoveryFraming(unittest.TestCase):
    def test_command_and_file(self):
        fake = FakeDevice()
        client = object.__new__(usbdfu.RecoveryDevice)
        client.device = fake
        client.send_command("ramdisk")
        request_type, request, value, index, payload = fake.ctrl_calls[-1]
        self.assertEqual((request_type, request, value, index), (0x40, 0, 0, 0))
        self.assertEqual(payload, b"ramdisk\x00")

        payload = b"\x01" * (0x8000 + 10)
        client.send_file(payload)
        self.assertEqual(fake.ctrl_calls[-1][:4], (0x41, 0, 0, 0))
        self.assertEqual([length for _ep, length in fake.bulk_writes], [0x8000, 10])
        self.assertTrue(all(ep == 0x04 for ep, _length in fake.bulk_writes))

    def test_zlp_when_length_multiple_of_512(self):
        fake = FakeDevice()
        client = object.__new__(usbdfu.RecoveryDevice)
        client.device = fake
        client.send_file(b"\x02" * 1024)
        self.assertEqual([length for _ep, length in fake.bulk_writes], [1024, 0])


class TestDfuFraming(unittest.TestCase):
    def test_small_file_has_crc_tail(self):
        fake = FakeDevice()
        client = object.__new__(usbdfu.DFUDevice)
        client.device = fake
        client.send_buffer(b"abc")
        uploads = [call for call in fake.ctrl_calls if call[0] == 0x21 and call[4]]
        request_type, request, value, index, payload = uploads[0]
        self.assertEqual((request_type, request, value, index), (0x21, 1, 0, 0))
        self.assertEqual(payload[:3], b"abc")
        self.assertEqual(payload[3:15], usbdfu.DFU_XBUF)
        self.assertEqual(len(payload), 3 + 12 + 4)
        crc = int.from_bytes(payload[-4:], "little")
        expected = 0xFFFFFFFF
        for byte in b"abc" + usbdfu.DFU_XBUF:
            expected = usbdfu._crc32_update(expected, byte)
        self.assertEqual(crc, expected)

    def test_crc_covers_all_packets(self):
        data = b"\x11" * 0x800 + b"\x22" * 10
        fake = FakeDevice()
        client = object.__new__(usbdfu.DFUDevice)
        client.device = fake
        client.send_buffer(data)
        uploads = [call for call in fake.ctrl_calls if call[0] == 0x21 and call[4]]
        self.assertEqual(len(uploads), 2)
        self.assertEqual(len(uploads[0][4]), 0x800)
        self.assertEqual(len(uploads[1][4]), 10 + 12 + 4)
        expected = 0xFFFFFFFF
        for byte in data + usbdfu.DFU_XBUF:
            expected = usbdfu._crc32_update(expected, byte)
        self.assertEqual(int.from_bytes(uploads[1][4][-4:], "little"), expected)
        # 结束通知：空 DNLOAD，wValue = 包数量
        finish = [call for call in fake.ctrl_calls if call[0] == 0x21 and not call[4]]
        self.assertTrue(finish)
        self.assertEqual(finish[-1][2], 2)

    def test_split_when_last_chunk_plus_tail_exceeds_packet(self):
        data = b"\x33" * 0x800 + b"\x44" * 0x7F8
        fake = FakeDevice()
        client = object.__new__(usbdfu.DFUDevice)
        client.device = fake
        client.send_buffer(data)
        uploads = [call for call in fake.ctrl_calls if call[0] == 0x21 and call[4]]
        self.assertEqual(len(uploads), 3)
        self.assertEqual([len(call[4]) for call in uploads], [0x800, 0x7F8, 16])
        self.assertEqual([call[2] for call in uploads], [0, 1, 1])
        expected = 0xFFFFFFFF
        for byte in data + usbdfu.DFU_XBUF:
            expected = usbdfu._crc32_update(expected, byte)
        self.assertEqual(int.from_bytes(uploads[2][4][-4:], "little"), expected)

    def test_error_state_raises(self):
        class ErrorStateDevice(FakeDevice):
            def ctrl_transfer(self, request_type, request, value, index, data=None, timeout=None):
                if request_type == 0xA1 and request == 5:
                    return [10]
                return super().ctrl_transfer(request_type, request, value, index, data, timeout)

        client = object.__new__(usbdfu.DFUDevice)
        client.device = ErrorStateDevice()
        with self.assertRaises(usbdfu.UsbError):
            client.send_buffer(b"abc")


if __name__ == "__main__":
    unittest.main(verbosity=2)
