"""用本地 IPSW 生成可引导的“打补丁 + 注入 ssh”固件集合。"""

from __future__ import annotations

import os
import shutil

from . import dmg, fuzzypatch, hfs, img3, ipsw, lzss

DATA_DIR = ipsw.DATA_DIR

# 设备侧已验证可加载的 xpwn 压缩 kernelcache / HFS ramdisk。Python 自建的
# 快速 LZSS 流与 HFS 重建后的 catalog 设备尚未接受，所以默认引导时用这里的
# 参考镜像；iBSS/iBEC/DeviceTree 仍由 Python 现场生成（与 jar 逐字节一致）。
REFERENCE = {
    "kernelcache": "kernelcache.release.n90",
    "ramdisk": "058-1056-002.dmg",
}

PATCHES = {
    "ibss": "nor7.ibss.patch.json",
    "ibec": "nor7.ibec.patch.json",
    "kernelcache": "kernel7.patch.json",
}


class PrepareError(Exception):
    pass


def _patch(data: bytes, patch_name: str, log) -> bytes:
    path = os.path.join(DATA_DIR, patch_name)
    if not os.path.isfile(path):
        raise PrepareError(f"缺少补丁文件：{path}")
    specs = fuzzypatch.load_patch_file(path)
    patched, results = fuzzypatch.apply_patches(data, specs, 80, log=log)
    applied = sum(1 for item in results if item["applied"])
    if applied != len(results):
        log.warn(f"{patch_name}: 只应用了 {applied}/{len(results)} 个补丁")
    return patched


def _copy_reference(key: str, out: str, log) -> bool:
    src = os.path.join(DATA_DIR, "reference", REFERENCE[key])
    if not os.path.isfile(src):
        return False
    shutil.copyfile(src, out)
    log.warn(f"{key} 使用 data/reference/{REFERENCE[key]}（已验证可被设备加载的参考镜像）")
    return True


def build(ipsw_path: str, ap: str, workdir: str, log, use_reference: bool = False) -> dict:
    """解密 → 打补丁 →（ramdisk）注入 ssh.tar → 重新加密，返回文件路径。

    use_reference=True 时，kernelcache/ramdisk 直接用 data/reference 下的参考
    镜像（仅 n90ap / iOS 7.0.4）；其余文件照常生成。
    """
    archive = ipsw.Ipsw(ipsw_path)
    try:
        members = ipsw.resolve_members(archive, ap)
        keys = ipsw.load_keys(ap)
        os.makedirs(workdir, exist_ok=True)
        result = {}

        def plain(name: str) -> bytes:
            return archive.read(members[name])

        # iBSS
        log.info("处理 iBSS ...")
        raw = plain("ibss")
        iv, key = ipsw.key_bytes(keys, "iBSSIV"), ipsw.key_bytes(keys, "iBSSKey")
        decrypted = img3.decrypt_file(raw, key, iv)
        patched = _patch(img3.Img3.parse(decrypted).data_tag.data, PATCHES["ibss"], log)
        image = img3.Img3.parse(decrypted)
        image.replace_data(patched)
        out = os.path.join(workdir, "iBSS.pwned")
        with open(out, "wb") as fp:
            fp.write(img3.encrypt_file(image.encode(), raw, key, iv))
        result["ibss"] = out
        log.success(f"iBSS → {out}")

        # iBEC（恢复模式里由 iBSS 加载；SSH ramdisk 的 ramdisk/devicetree/bootx
        # 命令是由 iBEC 处理的，iBSS 本身不接受这些命令）
        log.info("处理 iBEC ...")
        raw = plain("ibec")
        iv, key = ipsw.key_bytes(keys, "iBECIV"), ipsw.key_bytes(keys, "iBECKey")
        decrypted = img3.decrypt_file(raw, key, iv)
        patched = _patch(img3.Img3.parse(decrypted).data_tag.data, PATCHES["ibec"], log)
        image = img3.Img3.parse(decrypted)
        image.replace_data(patched)
        out = os.path.join(workdir, "iBEC.pwned")
        with open(out, "wb") as fp:
            fp.write(img3.encrypt_file(image.encode(), raw, key, iv))
        result["ibec"] = out
        log.success(f"iBEC → {out}")

        # kernelcache（IMG3 的 DATA 是 complzss：必须先解压、对解压后的内核
        # 打补丁、再压缩回去。直接在压缩流上匹配补丁只会得到错误的改动）
        log.info("处理 kernelcache ...")
        raw = plain("kernelcache")
        iv, key = ipsw.key_bytes(keys, "KernelcacheIV"), ipsw.key_bytes(keys, "KernelcacheKey")
        out = os.path.join(workdir, "kernelcache.pwned")
        if not (use_reference and ap == "n90ap" and _copy_reference("kernelcache", out, log)):
            decrypted = img3.decrypt_file(raw, key, iv)
            compressed = img3.Img3.parse(decrypted).data_tag.data
            plain_kernel, comp_header, comp_trailing = lzss.expand(compressed)
            patched = _patch(plain_kernel, PATCHES["kernelcache"], log)
            new_compressed = lzss.build(patched, comp_header, comp_trailing)
            with open(out, "wb") as fp:
                fp.write(img3.replace_data_in_template(new_compressed, raw, key, iv))
        result["kernelcache"] = out
        log.success(f"kernelcache → {out}")

        # ramdisk（解密 → 解 DMG → HFS+ 写入 ssh.tar → 重新打包 → 加密）
        log.info("处理 ramdisk（注入 ssh.tar）...")
        raw = plain("ramdisk")
        iv, key = ipsw.key_bytes(keys, "restoreiv"), ipsw.key_bytes(keys, "restorekey")
        out = os.path.join(workdir, "ramdisk.pwned")
        if not (use_reference and ap == "n90ap" and _copy_reference("ramdisk", out, log)):
            decrypted = img3.decrypt_file(raw, key, iv)
            payload = img3.Img3.parse(decrypted).data_tag.data
            volume_raw, info = dmg.load_container(payload, log=log)
            volume = hfs.Volume(volume_raw, log=log)
            with open(os.path.join(DATA_DIR, "ssh.tar"), "rb") as fp:
                volume.inject_tar(fp.read())
            new_volume = volume.save()
            volume.selfcheck()
            if info.get("container") == "udif":
                new_payload = dmg.build_container(new_volume, sector_count=len(new_volume) // 512)
            else:
                new_payload = new_volume  # 原本就是裸 HFS+ 卷，保持裸 HFS+
            image = img3.Img3.parse(decrypted)
            image.replace_data(new_payload)
            with open(out, "wb") as fp:
                fp.write(img3.encrypt_file(image.encode(), raw, key, iv))
        result["ramdisk"] = out
        log.success(f"ramdisk → {out}")

        # DeviceTree / manifest 原样
        for name in ("devicetree", "manifest"):
            out = os.path.join(workdir, os.path.basename(members[name]))
            with open(out, "wb") as fp:
                fp.write(plain(name))
            result[name] = out
        log.success("DeviceTree / manifest 已就绪")
        return result
    finally:
        archive.close()
