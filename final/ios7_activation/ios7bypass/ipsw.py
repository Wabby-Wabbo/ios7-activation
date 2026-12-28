"""本地 IPSW 读取、Restore.plist 解析与固件密钥。"""

from __future__ import annotations

import os
import plistlib
import zipfile

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
KEYS_PATH = os.path.join(DATA_DIR, "all_keys.plist")


class IpswError(Exception):
    pass


def load_keys(ap: str) -> dict:
    if not os.path.isfile(KEYS_PATH):
        raise IpswError(f"缺少密钥文件：{KEYS_PATH}")
    with open(KEYS_PATH, "rb") as fp:
        keys = plistlib.load(fp)
    entry = keys.get(ap)
    if not entry:
        raise IpswError(f"all_keys.plist 里没有 {ap} 的条目")
    return {str(k): str(v) for k, v in entry.items()}


def key_bytes(entry: dict, name: str) -> bytes:
    value = entry.get(name)
    if not value:
        raise IpswError(f"密钥缺失：{name}")
    return bytes.fromhex(value)


class Ipsw:
    def __init__(self, path: str):
        if not os.path.isfile(path):
            raise IpswError(f"IPSW 不存在：{path}")
        self.path = path
        self.zip = zipfile.ZipFile(path)
        self._names = self.zip.namelist()

    def close(self) -> None:
        self.zip.close()

    def names(self) -> list[str]:
        return list(self._names)

    def has(self, name: str) -> bool:
        return self._match(name) is not None

    def _match(self, name: str) -> str | None:
        if name in self._names:
            return name
        base = os.path.basename(name)
        matches = [candidate for candidate in self._names
                   if os.path.basename(candidate) == base]
        return matches[0] if matches else None

    def read(self, name: str) -> bytes:
        resolved = self._match(name)
        if resolved is None:
            raise IpswError(f"IPSW 里找不到 {name}")
        return self.zip.read(resolved)

    def restore_info(self) -> dict:
        raw = self.read("Restore.plist")
        try:
            return plistlib.loads(raw)
        except Exception as exc:  # noqa: BLE001
            raise IpswError(f"Restore.plist 解析失败：{exc}") from exc


def resolve_members(ipsw: Ipsw, ap: str) -> dict:
    """返回 iBSS / kernelcache / ramdisk / devicetree / manifest 的成员名。"""
    info = ipsw.restore_info()
    short = ap[:-2] if ap.endswith("ap") else ap
    kernel = None
    by_target = info.get("KernelCachesByTarget") or {}
    if isinstance(by_target, dict):
        entry = by_target.get(short)
        if isinstance(entry, dict):
            kernel = entry.get("Release")
    if not kernel:
        legacy = info.get("RestoreKernelCaches") or {}
        if isinstance(legacy, dict):
            kernel = legacy.get("Release")
    ramdisk = None
    ramdisks = info.get("RestoreRamDisks") or {}
    if isinstance(ramdisks, dict):
        ramdisk = ramdisks.get("User") or ramdisks.get("Restore")
    members = {
        "ibss": f"Firmware/dfu/iBSS.{ap}.RELEASE.dfu",
        "ibec": f"Firmware/dfu/iBEC.{ap}.RELEASE.dfu",
        "devicetree": f"Firmware/all_flash/all_flash.{ap}.production/DeviceTree.{ap}.img3",
        "manifest": f"Firmware/all_flash/all_flash.{ap}.production/manifest",
        "kernelcache": kernel,
        "ramdisk": ramdisk,
    }
    missing = [f"{key}={value}" for key, value in members.items()
               if not value or not ipsw.has(value)]
    if missing:
        raise IpswError("IPSW 缺少必要文件：" + "；".join(missing))
    return members
