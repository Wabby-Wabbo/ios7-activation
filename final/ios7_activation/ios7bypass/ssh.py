"""SSH 传输层：优先 paramiko，没有则退回系统 ssh/scp（仅密钥认证可用）。

iOS 7 的 SSH ramdisk 固定是 root / alpine，端口是设备 22（经 usbmux 转发到
本机 2022，或经 iproxy 到 6414）。
"""

from __future__ import annotations

import base64
import io
import os
import shutil

from .util import run


def enable_legacy_algorithms() -> None:
    """让 paramiko 支持 iOS 7 ramdisk 里 OpenSSH 5.x 的老算法。

    那个 sshd（ssh.tar 自带）只支持 ``diffie-hellman-group14-sha1`` /
    ``group1-sha1`` / ``group-exchange-sha1`` 和 ``ssh-rsa`` 主机密钥；
    paramiko 5.x 默认把这些 SHA-1 算法都关掉了，不补回来会在密钥交换阶段
    直接失败（no matching key exchange method / no matching host key type）。
    """
    try:
        import hashlib

        from paramiko import RSAKey
        from paramiko import transport as pt
        from paramiko.kex_gex import KexGexSHA256
        from paramiko.kex_group14 import KexGroup14SHA256
    except ImportError:  # 没装 paramiko 时走系统 ssh 兜底
        return

    if getattr(pt.Transport, "_ios7_legacy_enabled", False):
        return

    class KexGroup14SHA1(KexGroup14SHA256):
        name = "diffie-hellman-group14-sha1"
        hash_algo = hashlib.sha1

    class KexGroup1(KexGroup14SHA1):
        # RFC 2409 group 2（1024-bit MODP）
        P = int(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)
        name = "diffie-hellman-group1-sha1"

        def _generate_x(self):
            import os as _os

            while True:
                x = int.from_bytes(_os.urandom(20), "big")
                if 1 < x < self.P - 1:
                    self.x = x
                    return

    class KexGexSHA1(KexGexSHA256):
        name = "diffie-hellman-group-exchange-sha1"
        hash_algo = hashlib.sha1
        min_bits = 1024

    for name, cls in (
        ("diffie-hellman-group14-sha1", KexGroup14SHA1),
        ("diffie-hellman-group1-sha1", KexGroup1),
        ("diffie-hellman-group-exchange-sha1", KexGexSHA1),
    ):
        pt.Transport._kex_info.setdefault(name, cls)
        if name not in pt.Transport._preferred_kex:
            pt.Transport._preferred_kex = tuple(pt.Transport._preferred_kex) + (name,)
    pt.Transport._key_info.setdefault("ssh-rsa", RSAKey)
    if "ssh-rsa" not in pt.Transport._preferred_keys:
        pt.Transport._preferred_keys = tuple(pt.Transport._preferred_keys) + ("ssh-rsa",)
    # paramiko 5.x 从 RSAKey.HASHES 里删掉了旧 ssh-rsa（SHA-1）。OpenSSH 5.2p1
    # 的主机密钥签名就是 SHA-1，不补回去会出现
    # “Signature verification (ssh-rsa) failed.”。
    try:
        from cryptography.hazmat.primitives import hashes

        RSAKey.HASHES.setdefault("ssh-rsa", hashes.SHA1)
    except Exception:  # noqa: BLE001
        pass
    pt.Transport._ios7_legacy_enabled = True


class SSHError(Exception):
    pass


class Transport:
    """最小 SSH 接口：run / get_bytes / put_bytes / close。"""

    def run(self, command: str, timeout: float = 60.0) -> tuple[int, str]:
        raise NotImplementedError

    def get_bytes(self, remote_path: str) -> bytes:
        raise NotImplementedError

    def put_bytes(self, data: bytes, remote_path: str, mode: int | None = None) -> None:
        raise NotImplementedError

    def close(self) -> None:
        pass

    def exists(self, remote_path: str) -> bool:
        code, _ = self.run(f"test -e {shlex_quote(remote_path)}")
        return code == 0

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()


def shlex_quote(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


class ParamikoTransport(Transport):
    def __init__(self, client, sftp):
        self.client = client
        self.sftp = sftp

    @classmethod
    def connect(cls, host: str, port: int, username: str, password: str,
                timeout: float = 15.0) -> "ParamikoTransport":
        try:
            import paramiko
        except ImportError as exc:  # pragma: no cover
            raise SSHError("需要 paramiko：py -m pip install paramiko") from exc
        enable_legacy_algorithms()
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname=host,
            port=port,
            username=username,
            password=password,
            timeout=timeout,
            banner_timeout=timeout,
            auth_timeout=timeout,
            look_for_keys=False,
            allow_agent=False,
        )
        sftp = client.open_sftp()
        return cls(client, sftp)

    def run(self, command: str, timeout: float = 60.0) -> tuple[int, str]:
        _stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        code = stdout.channel.recv_exit_status()
        return code, (out + err)

    def get_bytes(self, remote_path: str) -> bytes:
        with self.sftp.open(remote_path, "rb") as fp:
            return fp.read()

    def put_bytes(self, data: bytes, remote_path: str, mode: int | None = None) -> None:
        with self.sftp.open(remote_path, "wb") as fp:
            fp.write(data)
        if mode is not None:
            try:
                self.sftp.chmod(remote_path, mode)
            except OSError:
                pass

    def close(self) -> None:
        try:
            self.sftp.close()
        except Exception:
            pass
        try:
            self.client.close()
        except Exception:
            pass


class CommandTransport(Transport):
    """无 paramiko 时的兜底：用系统 ssh/scp（需已配置密钥，或 Unix 上装了 sshpass）。"""

    def __init__(self, host: str, port: int, username: str, password: str | None = None):
        self.host = host
        self.port = port
        self.username = username
        self.ssh = shutil.which("ssh")
        self.scp = shutil.which("scp")
        if not self.ssh:
            raise SSHError("系统里没有 ssh，也没有安装 paramiko")
        self.sshpass = shutil.which("sshpass")
        self.password = password

    def _base(self, program: str) -> list[str]:
        cmd = [program, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
               "-o", "LogLevel=ERROR", "-P" if program.endswith("scp") else "-p", str(self.port)]
        if self.password and self.sshpass:
            cmd = [self.sshpass, f"-p{self.password}"] + cmd
        return cmd

    def run(self, command: str, timeout: float = 60.0) -> tuple[int, str]:
        cmd = self._base(self.ssh) + [f"{self.username}@{self.host}", command]
        proc = run(cmd, timeout=timeout)
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")

    def get_bytes(self, remote_path: str) -> bytes:
        code, out = self.run(f"base64 {shlex_quote(remote_path)}")
        if code != 0:
            raise SSHError(f"读取 {remote_path} 失败: {out}")
        return base64.b64decode("".join(out.split()), validate=False)

    def put_bytes(self, data: bytes, remote_path: str, mode: int | None = None) -> None:
        encoded = base64.b64encode(data).decode("ascii")
        target = shlex_quote(remote_path)
        code, out = self.run(f"echo {encoded} | base64 -d > {target}")
        if code != 0:
            raise SSHError(f"写入 {remote_path} 失败: {out}")
        if mode is not None:
            self.run(f"chmod {mode:o} {target}")


def connect(host: str, port: int, username: str = "root", password: str = "alpine",
            timeout: float = 15.0, prefer_paramiko: bool = True) -> Transport:
    if prefer_paramiko:
        try:
            import paramiko  # noqa: F401
        except ImportError:
            pass
        else:
            return ParamikoTransport.connect(host, port, username, password, timeout)
    return CommandTransport(host, port, username, password)


def wait_for_ssh(host: str, port: int, username: str = "root", password: str = "alpine",
                 timeout: float = 120.0, log=None) -> Transport:
    import time

    try:
        import paramiko  # noqa: F401
    except ImportError:
        if not shutil.which("sshpass"):
            raise SSHError("缺少 paramiko：请先执行  py -m pip install paramiko  再重试")
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            transport = connect(host, port, username, password, timeout=8.0)
            # 用 shell 内建命令探测：恢复 ramdisk 里没有 /usr/bin/id。
            code, _ = transport.run("echo ok")
            if code == 0:
                if log:
                    log.success(f"SSH 已就绪：{username}@{host}:{port}")
                return transport
            transport.close()
        except Exception as exc:  # paramiko 抛的异常类型很多
            last_error = exc
        time.sleep(2.0)
    raise SSHError(f"等待 SSH 超时：{host}:{port} ({last_error})")
