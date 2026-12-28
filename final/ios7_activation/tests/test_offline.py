"""离线自测（不需要设备）。

    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import io
import os
import plistlib
import struct
import sys
import tarfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ios7bypass import aes, dmg, fuzzypatch, hacktivate, hfs, img3  # noqa: E402

JAR_RES = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "ios7-activation", "jar", "res")
PROJECT_DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


# --------------------------------------------------------------------- 构建假 IMG3
def make_img3(plain: bytes, key: bytes, iv: bytes) -> bytes:
    encrypted = aes.cbc_encrypt(key, iv, plain)

    def tag(name: str, data: bytes) -> bytes:
        total = len(data) + 12
        pad = (-total) % 4
        return struct.pack("<III", struct.unpack(">I", name.encode())[0], total + pad, len(data)) + data + b"\0" * pad

    body = tag("TYPE", b"n90ap\0\0\0") + tag("KBAG", struct.pack("<I", 1) + iv + b"\x11" * 32) + tag("DATA", encrypted)
    full = img3.HEADER_SIZE + len(body)
    data_size = full - img3.HEADER_SIZE
    header = struct.pack("<IIII", img3.IMG3_MAGIC, full, data_size, data_size) + b"ibss"
    return header + body


class TestAes(unittest.TestCase):
    def test_fips_vectors(self):
        vectors = [
            ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
            ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
            ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
             "8ea2b7ca516745bfeafc49904b496089"),
        ]
        plain = bytes.fromhex("00112233445566778899aabbccddeeff")
        for key_hex, expected in vectors:
            cipher = aes.AES(bytes.fromhex(key_hex))
            ciphertext = cipher.encrypt_block(plain)
            self.assertEqual(ciphertext.hex(), expected)
            self.assertEqual(cipher.decrypt_block(ciphertext), plain)


class TestImg3(unittest.TestCase):
    def test_roundtrip(self):
        key, iv = bytes(range(32)), bytes(range(16))
        plain = bytes(range(256)) * 16
        blob = make_img3(plain, key, iv)
        parsed = img3.Img3.parse(blob)
        self.assertEqual([t.name for t in parsed.tags], ["TYPE", "KBAG", "DATA"])

        decrypted = img3.decrypt_file(blob, key, iv)
        self.assertEqual(img3.Img3.parse(decrypted).data_tag.data, plain)

        patched = bytearray(plain)
        patched[32:36] = b"\xde\xad\xbe\xef"
        base = img3.Img3.parse(decrypted)
        base.replace_data(bytes(patched))
        rebuilt = img3.encrypt_file(base.encode(), blob, key, iv)
        self.assertEqual(len(rebuilt), len(blob))
        self.assertEqual(aes.cbc_decrypt(key, iv, img3.Img3.parse(rebuilt).data_tag.data), bytes(patched))
        self.assertEqual(img3.Img3.parse(rebuilt).find("KBAG").data[4:20], iv)

    def test_no_key_passthrough(self):
        blob = make_img3(b"\x00" * 64, b"k" * 16, b"i" * 16)
        self.assertEqual(img3.decrypt_file(blob, None, None), blob)

    def test_template_tag_padding_and_header_sizes_preserved(self):
        # Apple 的 IMG3 tag 末尾常带额外零填充（TYPE 32 / VERS 44 / KBAG 128 ...）。
        # 重新打包必须保留模板布局，否则 iBSS 会拒绝加载。
        key, iv = bytes(range(16)), bytes(range(16))
        plain = bytes(range(256)) * 16
        encrypted = aes.cbc_encrypt(key, iv, plain)

        def raw_tag(name: str, data: bytes, extra: int = 0) -> bytes:
            total = 12 + len(data) + extra
            return (struct.pack("<III", struct.unpack(">I", name.encode())[0], total, len(data))
                    + data + b"\x00" * extra)

        body = (raw_tag("TYPE", b"ibss", 16)
                + raw_tag("KBAG", struct.pack("<I", 1) + iv + b"\x11" * 32, 12)
                + raw_tag("DATA", encrypted))
        full = img3.HEADER_SIZE + len(body)
        template = (struct.pack("<IIII", img3.IMG3_MAGIC, full, full - img3.HEADER_SIZE,
                               full - img3.HEADER_SIZE) + b"ibss") + body

        decrypted = img3.decrypt_file(template, key, iv)
        base = img3.Img3.parse(decrypted)
        self.assertEqual(base.data_tag.data, plain)
        base.replace_data(plain[:100] + b"\xaa" * 4 + plain[104:])
        rebuilt = img3.encrypt_file(base.encode(), template, key, iv)

        self.assertEqual(len(rebuilt), len(template))
        self.assertEqual(rebuilt[20:20 + 32], template[20:20 + 32])  # TYPE tag 含填充原样保留
        full_size = struct.unpack("<I", rebuilt[4:8])[0]
        self.assertEqual(struct.unpack("<II", rebuilt[8:16]),
                         (full_size - img3.HEADER_SIZE, full_size - img3.HEADER_SIZE))
        self.assertEqual(
            aes.cbc_decrypt(key, iv, img3.Img3.parse(rebuilt).data_tag.data),
            plain[:100] + b"\xaa" * 4 + plain[104:])


class TestFuzzyPatch(unittest.TestCase):
    def setUp(self):
        self.patch_json = os.path.join(JAR_RES, "nor7.ibec.patch.json")
        if not os.path.exists(self.patch_json):
            # 归档后项目是自包含的：用随项目打包的同一份补丁文件
            self.patch_json = os.path.join(PROJECT_DATA, "nor7.ibec.patch.json")
        if not os.path.exists(self.patch_json):
            self.skipTest("没有补丁文件 nor7.ibec.patch.json")

    def test_exact_and_fuzzy(self):
        specs = fuzzypatch.load_patch_file(self.patch_json)
        data = bytearray(os.urandom(300000))
        positions = []
        offset = 1000
        for spec in specs:
            data[offset:offset + len(spec.pattern)] = spec.pattern
            positions.append(offset)
            offset += 7000
        patched, results = fuzzypatch.apply_patches(bytes(data), specs, 80)
        self.assertTrue(all(r["applied"] for r in results))
        for pos, spec in zip(positions, specs):
            self.assertEqual(patched[pos + spec.offset:pos + spec.offset + len(spec.patch)], spec.patch)

        # 破坏 2 个非补丁位置字节，应仍然模糊命中
        mutated = bytearray(data)
        mutated[positions[0] + 1] ^= 0xFF
        mutated[positions[0] + 2] ^= 0x0F
        _patched, fuzzy_results = fuzzypatch.apply_patches(bytes(mutated), specs, 80)
        self.assertTrue(fuzzy_results[0]["applied"])
        self.assertLess(fuzzy_results[0]["score"], 1.0)


class TestDmg(unittest.TestCase):
    def test_roundtrip(self):
        raw = hfs.format_volume(block_size=4096, total_blocks=1024)
        container = dmg.build_container(raw)
        self.assertTrue(dmg.is_koly(container))
        extracted, info = dmg.load_container(container)
        self.assertEqual(extracted, raw)
        self.assertEqual(info["container"], "udif")


class TestHfs(unittest.TestCase):
    def _tar(self) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            for name, payload, mode in (
                ("bin/bash", b"B" * 20000, 0o755),
                ("usr/lib/test.dylib", b"D" * 3000, 0o644),
            ):
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                info.mode = mode
                tar.addfile(info, io.BytesIO(payload))
            link = tarfile.TarInfo("bin/sh")
            link.type = tarfile.SYMTYPE
            link.linkname = "bash"
            link.mode = 0o777
            tar.addfile(link)
        return buffer.getvalue()

    def test_inject_and_verify(self):
        volume = hfs.Volume(hfs.format_volume(block_size=4096, total_blocks=2048))
        added = volume.inject_tar(self._tar())
        self.assertGreaterEqual(added, 3)
        image = volume.save()
        volume.selfcheck()

        check = hfs.Volume(image)
        bin_id = hfs._be32(check._find(2, "bin")["data"], 8)
        self.assertEqual(len(check._file_payload(check._find(bin_id, "bash"))), 20000)
        self.assertEqual(check._file_payload(check._find(bin_id, "sh")), b"bash")
        self.assertIsNotNone(check._find(2, "usr"))


class MockTransport:
    """模拟 SSH ramdisk 设备，验证 hacktivate 的每一步逻辑。"""

    def __init__(self, with_gestalt: bool = True):
        self.files: dict[str, bytes] = {}
        self.dirs: set[str] = set()
        self.mounted = False
        self.rebooted = False
        self.commands: list[str] = []
        self.files[hacktivate.SETUP_APP + "/Setup"] = b"setup"
        if with_gestalt:
            self.files[hacktivate.MOBILEGESTALT] = plistlib.dumps(
                {"CacheExtra": {"Existing": 1}}, fmt=plistlib.FMT_BINARY)

    def run(self, command: str, timeout: float = 60.0) -> tuple[int, str]:
        self.commands.append(command)
        if command == "mount":
            if self.mounted:
                return 0, "/dev/disk0s1s1 on /mnt1 (hfs)\n/dev/disk0s1s2 on /mnt2 (hfs)\n"
            return 0, ""
        if "mount.sh" in command:
            self.mounted = True
            return 0, "Mounting /dev/disk0s1s1 on /mnt1 ..\nMounting /dev/disk0s1s2 on /mnt2 .."
        if command.startswith("test -e "):
            path = command[len("test -e "):].strip().strip("'")
            if any(key == path or key.startswith(path.rstrip("/") + "/") for key in self.files):
                return 0, ""
            return 1, ""
        if command.startswith("rm -rf "):
            path = command[len("rm -rf "):].strip().strip("'")
            for key in [k for k in self.files if k == path or k.startswith(path.rstrip("/") + "/")]:
                del self.files[key]
            return 0, ""
        if command.startswith("/sbin/reboot") or command.startswith("reboot"):
            self.rebooted = True
            return 0, ""
        return 0, ""

    def get_bytes(self, path: str) -> bytes:
        return self.files[path]

    def put_bytes(self, data: bytes, path: str, mode: int | None = None) -> None:
        self.files[path] = data

    def exists(self, path: str) -> bool:
        return path in self.files


class TestHacktivateFlow(unittest.TestCase):
    def test_full_flow(self):
        transport = MockTransport()
        summary = hacktivate.hacktivate(transport, do_reboot=True)
        self.assertTrue(summary["mounted"])
        self.assertTrue(summary["setup_removed"])
        self.assertTrue(summary["gestalt_patched"])
        self.assertTrue(summary["rebooted"])
        self.assertNotIn(hacktivate.SETUP_APP + "/Setup", transport.files)
        plist = plistlib.loads(transport.files[hacktivate.MOBILEGESTALT])
        self.assertIs(plist["CacheExtra"][hacktivate.GESTALT_KEY], True)
        self.assertEqual(plist["CacheExtra"]["Existing"], 1)  # 原有键保留

    def test_missing_gestalt_is_created(self):
        transport = MockTransport(with_gestalt=False)
        hacktivate.hacktivate(transport, do_reboot=False)
        plist = plistlib.loads(transport.files[hacktivate.MOBILEGESTALT])
        self.assertIs(plist["CacheExtra"][hacktivate.GESTALT_KEY], True)

    def test_mount_failure_message(self):
        transport = MockTransport()
        transport.mounted = False
        original = transport.run

        def broken(cmd, timeout=60.0):
            if "mount.sh" in cmd:
                return 0, "mount_hfs: failed"
            return original(cmd, timeout)

        transport.run = broken
        with self.assertRaises(hacktivate.HacktivateError):
            hacktivate.mount_filesystems(transport)


if __name__ == "__main__":
    unittest.main(verbosity=2)
