"""在 SSH ramdisk 已就绪时，诊断 paramiko 5.1 与 OpenSSH 5.2p1 的握手问题。

现在设备在 ramdisk 里（sshd 已起）。连上后打印协商的 kex/host key；若
ssh-rsa 主机签名校验失败，尝试跳过主机密钥校验再登录；成功后直接跳激活。
"""

from __future__ import annotations

import os
import sys
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "vendor")):
    if path not in sys.path:
        sys.path.insert(0, path)

from ios7bypass import hacktivate, mux, ssh  # noqa: E402
from ios7bypass.util import Log  # noqa: E402


def main() -> int:
    log = Log()
    import paramiko
    from paramiko.transport import Transport as PTransport

    print("paramiko", paramiko.__version__, flush=True)
    ssh.enable_legacy_algorithms()
    fwd = mux.PortForwarder(local_port=2022, device_port=22)
    fwd.start()
    time.sleep(0.5)
    orig = PTransport._verify_key
    accepted = {}

    def accept(self, host_key, sig):
        accepted["key"] = host_key
        return None

    PTransport._verify_key = accept
    client = None
    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect("127.0.0.1", 2022, username="root", password="alpine",
                      timeout=15, banner_timeout=15, auth_timeout=15,
                      look_for_keys=False, allow_agent=False)
        tr = client.get_transport()
        print("negotiated kex:", getattr(tr, "kex_engine", None) and tr.kex_engine.name,
              "hostkey:", getattr(tr, "host_key_type", None), flush=True)
        _in, out, err = client.exec_command("id; uname -a")
        print("ID:", out.read().decode("utf-8", "replace").strip(), flush=True)
        print("ERR:", err.read().decode("utf-8", "replace").strip(), flush=True)
        transport = ssh.ParamikoTransport(client, client.open_sftp())
        client = None  # ownership moves to transport
        print("HACKTIVATE:", hacktivate.hacktivate(transport, do_reboot=True, log=log), flush=True)
        transport.close()
        print("ALL DONE", flush=True)
        return 0
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        return 1
    finally:
        PTransport._verify_key = orig
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
        fwd.stop()


if __name__ == "__main__":
    sys.exit(main())
