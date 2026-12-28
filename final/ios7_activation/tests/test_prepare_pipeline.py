"""用“合成 IPSW”离线验证 解密→打补丁→注入 ssh.tar→重新加密 的完整链路。"""

from __future__ import annotations

import os
import plistlib
import struct
import sys
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ios7bypass import aes, dmg, fuzzypatch, hfs, img3, ipsw, lzss, prepare  # noqa: E402
from ios7bypass.util import Log  # noqa: E402


def make_img3(plain: bytes, key: bytes, iv: bytes) -> bytes:
    encrypted = aes.cbc_encrypt(key, iv, plain[: len(plain) & ~0xF])
    encrypted += plain[len(plain) & ~0xF:]

    def tag(name: str, data: bytes) -> bytes:
        total = len(data) + 12
        pad = (-total) % 4
        return struct.pack("<III", struct.unpack(">I", name.encode())[0],
                           total + pad, len(data)) + data + b"\0" * pad

    body = (tag("TYPE", b"n90ap\0\0\0")
            + tag("KBAG", struct.pack("<I", 1) + iv + b"\x11" * 32)
            + tag("DATA", encrypted))
    full = img3.HEADER_SIZE + len(body)
    data_size = full - img3.HEADER_SIZE
    header = struct.pack("<IIII", img3.IMG3_MAGIC, full, data_size, data_size) + b"ibss"
    return header + body


class TestPreparePipeline(unittest.TestCase):
    def setUp(self):
        # 注意：不能用 tempfile.mkdtemp（本机 sandbox 下那种目录不可写）
        self.tmp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_work_prep")
        os.makedirs(self.tmp, exist_ok=True)
        self.log = Log()
        self.keys = ipsw.load_keys("n90ap")
        self.ibss_iv = bytes.fromhex(self.keys["iBSSIV"])
        self.ibss_key = bytes.fromhex(self.keys["iBSSKey"])
        self.ibec_iv = bytes.fromhex(self.keys["iBECIV"])
        self.ibec_key = bytes.fromhex(self.keys["iBECKey"])
        self.kc_iv = bytes.fromhex(self.keys["KernelcacheIV"])
        self.kc_key = bytes.fromhex(self.keys["KernelcacheKey"])
        self.rd_iv = bytes.fromhex(self.keys["restoreiv"])
        self.rd_key = bytes.fromhex(self.keys["restorekey"])

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _build_ipsw(self) -> tuple[str, bytes, bytes]:
        ibss_specs = fuzzypatch.load_patch_file(os.path.join(ipsw.DATA_DIR, "nor7.ibss.patch.json"))
        ibss_plain = bytearray(4096)
        ibss_plain[1024:1024 + len(ibss_specs[0].pattern)] = ibss_specs[0].pattern

        ibec_specs = fuzzypatch.load_patch_file(os.path.join(ipsw.DATA_DIR, "nor7.ibec.patch.json"))
        ibec_plain = bytearray(2048)
        ibec_plain[256:256 + len(ibec_specs[0].pattern)] = ibec_specs[0].pattern

        kernel_specs = fuzzypatch.load_patch_file(os.path.join(ipsw.DATA_DIR, "kernel7.patch.json"))
        kernel_plain = bytearray(8192)
        offset = 512
        for spec in kernel_specs[:3]:
            kernel_plain[offset:offset + len(spec.pattern)] = spec.pattern
            offset += 1024

        volume = hfs.format_volume(block_size=4096, total_blocks=2048)
        volume_dmg = dmg.build_container(volume)

        restore = {
            "ProductVersion": "7.0.4",
            "KernelCachesByTarget": {"n90": {"Release": "kernelcache.release.n90"}},
            "RestoreRamDisks": {"User": "058-1056-002.dmg"},
        }
        path = os.path.join(self.tmp, "test.ipsw")
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("Restore.plist", plistlib.dumps(restore))
            zf.writestr("Firmware/dfu/iBSS.n90ap.RELEASE.dfu",
                        make_img3(bytes(ibss_plain), self.ibss_key, self.ibss_iv))
            zf.writestr("Firmware/dfu/iBEC.n90ap.RELEASE.dfu",
                        make_img3(bytes(ibec_plain), self.ibec_key, self.ibec_iv))
            zf.writestr("kernelcache.release.n90",
                        make_img3(lzss.build(bytes(kernel_plain)), self.kc_key, self.kc_iv))
            zf.writestr("058-1056-002.dmg",
                        make_img3(volume_dmg, self.rd_key, self.rd_iv))
            zf.writestr("Firmware/all_flash/all_flash.n90ap.production/DeviceTree.n90ap.img3", b"DEVICETREE")
            zf.writestr("Firmware/all_flash/all_flash.n90ap.production/manifest", b"MANIFEST")
        return path, bytes(ibss_plain), bytes(kernel_plain)

    def test_build(self):
        path, ibss_plain, kernel_plain = self._build_ipsw()
        workdir = os.path.join(self.tmp, "work")
        prepared = prepare.build(path, "n90ap", workdir, self.log)

        # iBSS：补丁已写入
        raw = open(prepared["ibss"], "rb").read()
        plain = img3.Img3.parse(img3.decrypt_file(raw, self.ibss_key, self.ibss_iv)).data_tag.data
        spec = fuzzypatch.load_patch_file(os.path.join(ipsw.DATA_DIR, "nor7.ibss.patch.json"))[0]
        start = 1024 + spec.offset
        self.assertEqual(plain[start:start + len(spec.patch)], spec.patch)

        # iBEC：补丁已写入
        raw = open(prepared["ibec"], "rb").read()
        plain = img3.Img3.parse(img3.decrypt_file(raw, self.ibec_key, self.ibec_iv)).data_tag.data
        spec = fuzzypatch.load_patch_file(os.path.join(ipsw.DATA_DIR, "nor7.ibec.patch.json"))[0]
        start = 256 + spec.offset
        self.assertEqual(plain[start:start + len(spec.patch)], spec.patch)

        # kernelcache：前 3 个补丁已写入
        raw = open(prepared["kernelcache"], "rb").read()
        comp = img3.Img3.parse(img3.decrypt_file(raw, self.kc_key, self.kc_iv)).data_tag.data
        plain, _comp_header, _comp_trailing = lzss.expand(comp)
        offset = 512
        for spec in fuzzypatch.load_patch_file(os.path.join(ipsw.DATA_DIR, "kernel7.patch.json"))[:3]:
            start = offset + spec.offset
            self.assertEqual(plain[start:start + len(spec.patch)], spec.patch)
            offset += 1024

        # ramdisk：解出来后 HFS+ 里应有 ssh.tar 的 sbin/sshd
        raw = open(prepared["ramdisk"], "rb").read()
        payload = img3.Img3.parse(img3.decrypt_file(raw, self.rd_key, self.rd_iv)).data_tag.data
        volume_raw, _info = dmg.load_container(payload)
        volume = hfs.Volume(volume_raw)
        sbin = volume._find(2, "sbin")
        self.assertIsNotNone(sbin, "HFS+ 里没有 sbin 目录")
        sbin_id = hfs._be32(sbin["data"], 8)
        sshd = volume._find(sbin_id, "sshd")
        self.assertIsNotNone(sshd, "HFS+ 里没有 sbin/sshd")
        self.assertGreater(len(volume._file_payload(sshd)), 1000)

        self.assertTrue(os.path.isfile(prepared["devicetree"]))
        self.assertTrue(os.path.isfile(prepared["manifest"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
