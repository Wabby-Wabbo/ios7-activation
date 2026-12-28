"""iOS 7 跳激活（hacktivate）步骤，全部通过 SSH 完成。

来自 jar 附带的 ssh ramdisk（root/alpine）以及社区做法：

  1. 运行 mount.sh，挂载系统卷 /mnt1 和数据卷 /mnt2（iOS 7: disk0s1s1 /
     disk0s1s2）。
  2. 删除 /mnt1/Applications/Setup.app —— 跳过“你好→激活”向导。
  3. 修改 /mnt2/mobile/Library/Caches/com.apple.MobileGestalt.plist 的
     CacheExtra 字典，加入 a6vjPkzcRjrsXmniFsm0dg = true。mobileactivationd
     会把设备当作已激活（prod_fused/dev_fused），直接进桌面。
  4. 重启。

说明：本方法不解除 iCloud 账号绑定（查找我的 iPhone 仍在），只是跳过激活
界面；蜂窝信号/推送等 Apple 服务可能不可用，属于社区公认的“当 touch 用”。
"""

from __future__ import annotations

import os
import plistlib
import tempfile

from .ssh import SSHError, Transport, shlex_quote

GESTALT_KEY = "a6vjPkzcRjrsXmniFsm0dg"

ROOT_MNT = "/mnt1"
DATA_MNT = "/mnt2"
SETUP_APP = f"{ROOT_MNT}/Applications/Setup.app"
SETUP_BAK = f"{ROOT_MNT}/Applications/Setup_bak.app"
MOBILEGESTALT = f"{DATA_MNT}/mobile/Library/Caches/com.apple.MobileGestalt.plist"
# 少数 ramdisk 把数据卷挂到 /mnt2/private/var 下，做一个候选
MOBILEGESTALT_ALT = f"{DATA_MNT}/private/var/mobile/Library/Caches/com.apple.MobileGestalt.plist"


class HacktivateError(Exception):
    pass


def _mounts(transport: Transport) -> str:
    _code, out = transport.run("mount")
    return out


def mounts_ready(transport: Transport) -> bool:
    out = _mounts(transport)
    return ROOT_MNT in out and DATA_MNT in out


def mount_filesystems(transport: Transport, log=None) -> None:
    if mounts_ready(transport):
        if log:
            log.trace("文件系统已挂载")
        return
    if log:
        log.info("运行 mount.sh 挂载系统卷/数据卷 ...")
    code, out = transport.run("/bin/mount.sh 2>&1 || mount.sh 2>&1")
    if out.strip() and log:
        for line in out.strip().splitlines():
            log.trace("  " + line)
    if not mounts_ready(transport):
        # iOS 9+ 的数据卷有时需要 fsck
        transport.run("fsck_hfs -f /dev/disk0s1s2 >/dev/null 2>&1; /bin/mount.sh >/dev/null 2>&1")
    if not mounts_ready(transport):
        raise HacktivateError(
            "挂载失败：mount.sh 之后仍然看不到 /mnt1 与 /mnt2。"
            "请手动在 SSH 里执行 mount.sh 并检查输出（必要时先 fsck_hfs -f /dev/disk0s1s2）。"
        )


def remove_setup_app(transport: Transport, log=None) -> bool:
    """删除 Setup.app；返回是否真的删除过。"""
    removed = False
    for path in (SETUP_APP, SETUP_BAK):
        code, _ = transport.run(f"test -e {shlex_quote(path)}")
        if code == 0:
            transport.run(f"rm -rf {shlex_quote(path)}")
            code, _ = transport.run(f"test -e {shlex_quote(path)}")
            if code == 0:
                raise HacktivateError(f"无法删除 {path}")
            removed = True
            if log:
                log.success(f"已删除 {path}")
    if not removed and log:
        log.trace("Setup.app 已不存在，跳过")
    return removed


def _load_plist(data: bytes, path: str):
    try:
        return plistlib.loads(data)
    except Exception as exc:
        raise HacktivateError(f"无法解析 {path}: {exc}") from exc


def _pick_gestalt_path(transport: Transport) -> str:
    for path in (MOBILEGESTALT, MOBILEGESTALT_ALT):
        code, _ = transport.run(f"test -e {shlex_quote(path)}")
        if code == 0:
            return path
    return MOBILEGESTALT  # 不存在就按标准路径创建


def gestalt_path(transport: Transport) -> str:
    """当前设备上 MobileGestalt.plist 的实际路径（优先已存在的那个）。"""
    return _pick_gestalt_path(transport)


def patch_mobilegestalt(transport: Transport, log=None) -> bytes:
    """下载 → 修改 CacheExtra → 写回，返回写回后的 plist 内容。"""
    path = _pick_gestalt_path(transport)
    fmt = plistlib.FMT_BINARY
    if transport.exists(path):
        data = transport.get_bytes(path)
        try:
            fmt = plistlib.FMT_BINARY if data[:8] == b"bplist00" else plistlib.FMT_XML
            plist = _load_plist(data, path)
        except HacktivateError:
            raise
        if log:
            log.trace(f"读取 {path} ({len(data)} 字节)")
    else:
        plist = {}
        if log:
            log.warn(f"{path} 不存在，将创建一个新的 plist")
    if not isinstance(plist, dict):
        raise HacktivateError(f"{path} 的根节点不是字典")
    cache_extra = plist.get("CacheExtra")
    if not isinstance(cache_extra, dict):
        cache_extra = {}
        plist["CacheExtra"] = cache_extra
    already = cache_extra.get(GESTALT_KEY) is True
    cache_extra[GESTALT_KEY] = True
    payload = plistlib.dumps(plist, fmt=fmt, sort_keys=False)
    if already and transport.exists(path):
        if log:
            log.trace("CacheExtra 里已经有跳激活键，仍然重写一遍以规范格式")
    transport.put_bytes(payload, path, mode=0o644)
    transport.run(f"chown 501:501 {shlex_quote(path)} 2>/dev/null; chmod 644 {shlex_quote(path)}")
    if log:
        log.success(f"已写入 {path}（CacheExtra.{GESTALT_KEY}=true）")
    return payload


def verify(transport: Transport, log=None) -> None:
    path = _pick_gestalt_path(transport)
    data = transport.get_bytes(path)
    plist = _load_plist(data, path)
    cache_extra = plist.get("CacheExtra") if isinstance(plist, dict) else None
    if not isinstance(cache_extra, dict) or cache_extra.get(GESTALT_KEY) is not True:
        raise HacktivateError("校验失败：MobileGestalt 里的跳激活键没有生效")
    code, _ = transport.run(f"test -e {shlex_quote(SETUP_APP)}")
    if code == 0:
        raise HacktivateError("校验失败：Setup.app 仍然存在")
    if log:
        log.success("校验通过：Setup.app 已移除，MobileGestalt 已打补丁")


def reboot(transport: Transport, log=None) -> None:
    """ramdisk 里 /sbin/reboot 被 rc.boot 改名成 reboot_bak。"""
    for cmd in ("/sbin/reboot_bak", "reboot_bak", "/sbin/reboot", "reboot"):
        code, _ = transport.run(cmd, timeout=20)
        if code == 0:
            if log:
                log.success(f"已发送重启命令：{cmd}")
            return
    raise HacktivateError("无法重启设备：reboot_bak / reboot 都执行失败")


def hacktivate(transport: Transport, *, remove_setup: bool = True,
               do_reboot: bool = True, log=None) -> dict:
    """执行完整的跳激活流程，返回执行摘要。"""
    summary = {"mounted": False, "setup_removed": False, "gestalt_patched": False, "rebooted": False}

    code, out = transport.run("id")
    if log:
        log.trace("设备身份: " + out.strip())

    mount_filesystems(transport, log=log)
    summary["mounted"] = True

    if remove_setup:
        summary["setup_removed"] = remove_setup_app(transport, log=log)

    patch_mobilegestalt(transport, log=log)
    summary["gestalt_patched"] = True

    verify(transport, log=log)

    if do_reboot:
        reboot(transport, log=log)
        summary["rebooted"] = True
    return summary
