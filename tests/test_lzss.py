"""LZSS / complzss 离线测试。"""

from __future__ import annotations

import os
import random
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ios7bypass import lzss  # noqa: E402


class TestLzss(unittest.TestCase):
    def test_adler32_reference(self):
        self.assertEqual(lzss.adler32(b"Wikipedia"), 0x11E60398)

    def test_roundtrip_fast_encoder(self):
        random.seed(7)
        samples = [
            b"abc" * 1000,
            bytes(range(256)) * 40,
            b"\x00" * 20000,
            bytes(random.choice(b"abcdefgh 0123") for _ in range(60000)),
            os.urandom(50000),
        ]
        for data in samples:
            blob = lzss.compress_lzss_fast(data)
            self.assertEqual(lzss.decompress_lzss(blob), data)

    def test_roundtrip_tree_encoder(self):
        data = (b"kernel cache test " * 300) + bytes(range(256)) * 4
        blob = lzss.compress_lzss(data)
        self.assertEqual(lzss.decompress_lzss(blob), data)

    def test_expand_build_comp_header(self):
        plain = b"\x00\x01\x02\x03" * 5000
        blob = lzss.build(plain)
        plain2, header, trailing = lzss.expand(blob)
        self.assertEqual(plain2, plain)
        self.assertEqual(trailing, b"")
        self.assertEqual(len(header), lzss.COMP_HEADER_SIZE)
        sig, kind, checksum, lu, lc = lzss.HEADER.unpack_from(header, 0)
        self.assertEqual(sig, lzss.COMP_SIGNATURE)
        self.assertEqual(kind, lzss.LZSS_SIGNATURE)
        self.assertEqual(lu, len(plain))
        self.assertEqual(lc, len(blob) - lzss.COMP_HEADER_SIZE)
        self.assertEqual(checksum, lzss.adler32(plain))

    def test_short_decompressed_stream_is_zero_padded(self):
        # 模拟 Apple 压缩流解出的字节数比头部记录的少：补零后 Adler 仍应一致
        # （与 xpwn/jar 读缓冲的行为一致）。
        plain = b"\x00" * 1000
        body = lzss.compress_lzss_fast(b"\x00" * 996)
        header = bytearray(lzss.COMP_HEADER_SIZE)
        struct.pack_into(">IIIII", header, 0, lzss.COMP_SIGNATURE, lzss.LZSS_SIGNATURE,
                         lzss.adler32(plain), len(plain), len(body))
        out, _header, _trailing = lzss.expand(bytes(header) + body)
        self.assertEqual(out, plain)


if __name__ == "__main__":
    unittest.main()
