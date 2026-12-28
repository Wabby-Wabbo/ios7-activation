"""对比我们的 kernelcache 与 jar 成品（解密后）的 LZSS 头和压缩流。"""

from __future__ import annotations

import os
import struct
import sys
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "vendor")):
    if path not in sys.path:
        sys.path.insert(0, path)

from ios7bypass import img3, ipsw, lzss  # noqa: E402

IPSW = r"C:\Users\admin\iPhone3,1_7.0.4_11B554a_Restore.ipsw"


def main() -> int:
    ap = "n90ap"
    archive = ipsw.Ipsw(IPSW)
    keys = ipsw.load_keys(ap)
    iv, key = ipsw.key_bytes(keys, "KernelcacheIV"), ipsw.key_bytes(keys, "KernelcacheKey")
    jar_dir = os.path.join(os.environ["TEMP"], "ssh_rd", "ipsw_iphone31_11B554a")
    paths = {
        "jar": os.path.join(jar_dir, "kernelcache.release.n90"),
        "ours": os.path.join(ROOT, "work", "kernelcache.pwned"),
    }
    res = {}
    for label, p in paths.items():
        raw = open(p, "rb").read()
        dec = img3.decrypt_file(raw, key, iv)
        im = img3.Img3.parse(dec)
        data = im.data_tag.data
        hdr = data[:lzss.COMP_HEADER_SIZE]
        stream = data[lzss.COMP_HEADER_SIZE:]
        print(f"=== {label} raw={len(raw)} dec={len(dec)} DATA={len(data)} "
              f"tags={[t.name for t in im.tags]}")
        print(f"   hdr20={hdr[:20].hex()} stream={len(stream)}")
        print(f"   adler_field=0x{struct.unpack('<I', hdr[12:16])[0]:08x} "
              f"uncomp={struct.unpack('<I', hdr[16:20])[0]}")
        plain, _hh, trail = lzss.expand(data)
        print(f"   plain={len(plain)} trail={len(trail)} "
              f"adler_calc=0x{zlib.adler32(plain) & 0xffffffff:08x}")
        res[label] = (hdr, stream, plain, raw, dec, data)
    print("headers equal:", res["jar"][0] == res["ours"][0])
    diff = [i for i in range(lzss.COMP_HEADER_SIZE) if res["jar"][0][i] != res["ours"][0][i]]
    print("header diff bytes:", diff[:40], "count", len(diff))
    print("plain equal:", res["jar"][2] == res["ours"][2])
    if res["jar"][2] != res["ours"][2]:
        a, b = res["jar"][2], res["ours"][2]
        n = min(len(a), len(b))
        d = [i for i in range(n) if a[i] != b[i]]
        print("plain diff count", len(d), "first", d[:20])
    return 0


if __name__ == "__main__":
    sys.exit(main())
