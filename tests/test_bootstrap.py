"""设备检测 / 引导阶段（jar、Java、IPSW）的离线测试。"""

from __future__ import annotations

import os
import sys
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ios7bypass import bootstrap, device  # noqa: E402


class TestDevice(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(device.classify(0x1227), "DFU")
        self.assertEqual(device.classify(0x1222), "WTF")
        self.assertEqual(device.classify(0x1281), "Recovery")
        self.assertEqual(device.classify(0x1290), "Normal")
        self.assertTrue(device.classify(0x9999).startswith("Unknown"))

    def test_detect_runs(self):
        mode, devices = device.detect_mode()
        self.assertIn(mode, (None, "DFU", "WTF", "Recovery", "Normal"))
        self.assertIsInstance(devices, list)


class TestBootstrap(unittest.TestCase):
    def _make_ipsw(self, path: str, with_ibss: bool = True) -> None:
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("Restore.plist", b"<plist/>")
            if with_ibss:
                zf.writestr("Firmware/dfu/iBSS.n90ap.RELEASE.dfu", b"\x00" * 16)

    def test_validate_ipsw(self):
        root = os.path.dirname(os.path.abspath(__file__))
        good = os.path.join(root, "_good.ipsw")
        bad = os.path.join(root, "_bad.ipsw")
        try:
            self._make_ipsw(good)
            self._make_ipsw(bad, with_ibss=False)
            ok, message = bootstrap.validate_ipsw(good)
            self.assertTrue(ok, message)
            ok, message = bootstrap.validate_ipsw(bad)
            self.assertFalse(ok)
            self.assertIn("iBSS", message)
            ok, _ = bootstrap.validate_ipsw(os.path.join(root, "nope.ipsw"))
            self.assertFalse(ok)
        finally:
            for path in (good, bad):
                try:
                    os.remove(path)
                except OSError:
                    pass

    def test_find_java(self):
        path = bootstrap.find_java()
        if path is None:
            self.skipTest("本机没有安装 Java")
        self.assertTrue(os.path.isfile(path))

    def test_find_jar(self):
        path = bootstrap.find_jar()
        if path is None:
            self.skipTest("桌面上没有 SSH.jar")
        self.assertTrue(os.path.isfile(path))
        self.assertGreater(os.path.getsize(path), 100_000)

    def test_config_roundtrip(self):
        original = bootstrap.load_config()
        try:
            bootstrap.save_config({"jar": "X:\\tmp\\SSH.jar", "ipsw": ""})
            self.assertEqual(bootstrap.load_config().get("jar"), "X:\\tmp\\SSH.jar")
        finally:
            bootstrap.save_config(original)

    def test_jar_workdir_and_staged_name(self):
        self.assertTrue(bootstrap.jar_workdir().endswith("ssh_rd"))
        self.assertTrue(bootstrap.staged_ipsw().endswith(bootstrap.IPSW_NAME))

    def test_port_open_false_for_unused_port(self):
        self.assertFalse(bootstrap.port_open(1, timeout=0.2))


if __name__ == "__main__":
    unittest.main(verbosity=2)
