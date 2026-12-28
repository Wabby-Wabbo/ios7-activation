"""图形界面的接线测试：用模拟设备跑一遍 3~7 步（需要本机有图形环境）。"""

from __future__ import annotations

import os
import plistlib
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_offline import MockTransport  # noqa: E402

try:
    import tkinter as tk
except Exception:  # pragma: no cover
    tk = None

from ios7bypass import gui as gui_mod  # noqa: E402


@unittest.skipIf(tk is None, "没有 tkinter")
class TestGuiMock(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:  # pragma: no cover
            self.skipTest(f"没有图形环境: {exc}")
        self.root.withdraw()
        self._orig_ask = gui_mod.messagebox.askyesno
        self._orig_info = gui_mod.messagebox.showinfo
        gui_mod.messagebox.askyesno = lambda *a, **k: True
        gui_mod.messagebox.showinfo = lambda *a, **k: None
        self.app = gui_mod.App(self.root)
        self.transport = MockTransport()
        self.app.transport = self.transport
        self.app._refresh_buttons()

    def tearDown(self):
        gui_mod.messagebox.askyesno = self._orig_ask
        gui_mod.messagebox.showinfo = self._orig_info
        try:
            self.app.disconnect()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass

    def test_steps_run(self):
        app = self.app
        app.step_mount()
        app.step_setup()
        app.step_gestalt()
        app.step_verify()
        app.step_reboot()
        self.assertTrue(self.transport.rebooted)
        self.assertNotIn("Setup", " ".join(self.transport.files))
        plist = plistlib.loads(self.transport.files[gui_mod.hacktivate.MOBILEGESTALT])
        self.assertIs(plist["CacheExtra"][gui_mod.hacktivate.GESTALT_KEY], True)

    def test_buttons_disabled_before_connect(self):
        app = gui_mod.App(self.root)
        try:
            for step in gui_mod.STEPS[3:]:
                for button in app.buttons[step.key]:
                    self.assertEqual(str(button["state"]), "disabled", step.key)
        finally:
            app.root.destroy()


if __name__ == "__main__":
    unittest.main(verbosity=2)
