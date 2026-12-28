"""paramiko 老算法补丁的离线测试（iOS 7 ramdisk 的 OpenSSH 5.x 需要）。"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ios7bypass import ssh  # noqa: E402


class TestLegacyAlgorithms(unittest.TestCase):
    def setUp(self):
        ssh.enable_legacy_algorithms()
        from paramiko import transport as pt

        self.pt = pt

    def test_kex_algorithms_registered(self):
        for name in ("diffie-hellman-group14-sha1",
                     "diffie-hellman-group1-sha1",
                     "diffie-hellman-group-exchange-sha1"):
            self.assertIn(name, self.pt.Transport._kex_info)
            self.assertIn(name, self.pt.Transport._preferred_kex)

    def test_ssh_rsa_host_key_registered(self):
        self.assertIn("ssh-rsa", self.pt.Transport._key_info)
        self.assertIn("ssh-rsa", self.pt.Transport._preferred_keys)

    def test_group1_prime_and_x(self):
        cls = self.pt.Transport._kex_info["diffie-hellman-group1-sha1"]
        self.assertEqual(cls.P.bit_length(), 1024)
        instance = cls.__new__(cls)
        instance._generate_x()
        self.assertGreater(instance.x, 1)
        self.assertLess(instance.x, instance.P - 1)

    def test_idempotent(self):
        before_kex = self.pt.Transport._preferred_kex
        before_keys = self.pt.Transport._preferred_keys
        ssh.enable_legacy_algorithms()
        self.assertEqual(self.pt.Transport._preferred_kex, before_kex)
        self.assertEqual(self.pt.Transport._preferred_keys, before_keys)


if __name__ == "__main__":
    unittest.main(verbosity=2)
