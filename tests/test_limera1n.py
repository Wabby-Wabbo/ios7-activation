"""limera1n 同步实现（idevicerestore 流程）的离线测试。"""

from __future__ import annotations

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ios7bypass import limera1n  # noqa: E402


class TestPayload(unittest.TestCase):
    def test_payload_length(self):
        data = limera1n.load_payload()
        self.assertEqual(len(data), 560)
        # 开头是 ARM Thumb 的跳转/搬移指令序列，不是全 0
        self.assertNotEqual(data[:4], b"\x00\x00\x00\x00")

    def test_missing_payload_raises(self):
        old = limera1n.PAYLOAD_PATH
        limera1n.PAYLOAD_PATH = os.path.join(limera1n.DATA_DIR, "does-not-exist.bin")
        try:
            with self.assertRaises(limera1n.ExploitError):
                limera1n.load_payload()
        finally:
            limera1n.PAYLOAD_PATH = old


class TestHeapHeaders(unittest.TestCase):
    def test_headers_layout(self):
        shellcode = 0x8402B001
        stack = 0x8403BF9C
        buf = limera1n.build_heap_headers(shellcode, stack)
        self.assertEqual(len(buf), 0x800)
        for offset in range(0, 0x800, 0x40):
            size, count, code, sp = struct.unpack_from("<4I", buf, offset)
            self.assertEqual((size, count, code, sp), (0x405, 0x101, shellcode, stack))
            self.assertEqual(buf[offset + 16:offset + 0x40], b"\xCC" * 0x30)


class TestChipDetection(unittest.TestCase):
    def test_known_chips(self):
        self.assertEqual(limera1n._chip_from_serial("CPID:8930 CPRV:20 ..."), "8930")
        self.assertEqual(limera1n._chip_from_serial("CPID:8920 ..."), "8920")
        self.assertEqual(limera1n._chip_from_serial("CPID:8922 ..."), "8922")

    def test_empty_serial_defaults_to_8930(self):
        self.assertEqual(limera1n._chip_from_serial(""), "8930")

    def test_unknown_chip_raises(self):
        with self.assertRaises(limera1n.ExploitError):
            limera1n._chip_from_serial("CPID:8010 ...")

    def test_config_addresses(self):
        cfg = limera1n.CONFIGS["8930"]
        self.assertEqual(cfg["max_size"], 0x2C000)
        self.assertEqual(cfg["stack_address"], 0x8403BF9C)
        self.assertEqual(cfg["shellcode_address"], 0x8402B001)


if __name__ == "__main__":
    unittest.main(verbosity=2)
