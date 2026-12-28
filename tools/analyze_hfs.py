"""对比 jar 与我们的 ramdisk 的 HFS+ 卷头关键字段。"""

from __future__ import annotations

import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "vendor")):
    if path not in sys.path:
        sys.path.insert(0, path)

from ios7bypass import img3, ipsw  # noqa: E402


def describe(label: str, data: bytes) -> None:
    idx = data.find(b"H+")
    if idx < 0:
        print(label, "no H+ signature")
        return
    h = data[idx:idx + 512]
    # offsets within HFS+ volume header (big-endian)
    attrs, lmv, jib = struct.unpack(">III", h[4:16])
    fc, folc = struct.unpack(">II", h[32:40])
    bs, tb, fb, na = struct.unpack(">IIII", h[40:56])
    ncid, wc = struct.unpack(">II", h[64:72])
    print(f"{label}: H+@{idx:#x} attrs={attrs:#x} lmv={lmv:#x} jib={jib} "
          f"files={fc} folders={folc} bs={bs} total={tb} free={fb} "
          f"nextAlloc={na} nextCatID={ncid} writeCount={wc}")
    for name, off in (("alloc", 112), ("extents", 192), ("catalog", 272),
                      ("attrs", 352), ("startup", 432)):
        logical, clump, blocks = struct.unpack(">QII", h[off:off + 16])
        print(f"   {name}: logical={logical} blocks={blocks} "
              f"ext0={h[off + 16:off + 24].hex()}")
    # journal info block
    if jib and jib * 1 < len(data):
        j = data[jib * bs: jib * bs + 48]
        print("   journalInfo(@%d): %s" % (jib, j.hex()))


def main() -> int:
    jar_dir = os.path.join(os.environ["TEMP"], "ssh_rd", "ipsw_iphone31_11B554a")
    ap = "n90ap"
    archive = ipsw.Ipsw(r"C:\Users\admin\iPhone3,1_7.0.4_11B554a_Restore.ipsw")
    keys = ipsw.load_keys(ap)
    members = ipsw.resolve_members(archive, ap)
    iv, key = ipsw.key_bytes(keys, "restoreiv"), ipsw.key_bytes(keys, "restorekey")
    raw = archive.read(members["ramdisk"])
    data = img3.Img3.parse(img3.decrypt_file(raw, key, iv)).data_tag.data
    describe("original", data)
    jar_p = os.path.join(jar_dir, "058-1056-002.dmg")
    if os.path.exists(jar_p):
        jar_raw = open(jar_p, "rb").read()
        jar_data = img3.Img3.parse(img3.decrypt_file(jar_raw, key, iv)).data_tag.data
        describe("jar", jar_data)
    our_raw = open(os.path.join(ROOT, "work", "ramdisk.pwned"), "rb").read()
    our_data = img3.Img3.parse(img3.decrypt_file(our_raw, key, iv)).data_tag.data
    describe("ours", our_data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
