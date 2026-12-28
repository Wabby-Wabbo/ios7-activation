import os
import struct

JAR = os.path.join(os.environ.get("TEMP", r"C:\Users\admin\AppData\Local\Temp"),
                   "ssh_rd", "ipsw_iphone31_11B554a")
WORK = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ios7_activation\work"
DFU = os.path.join(JAR, "Firmware", "dfu")


def hdr(path):
    b = open(path, "rb").read()
    if b[:4] != b"3gmI":
        return f"{os.path.basename(path)}: len={len(b)} magic={b[:4]!r}"
    m, full, ds, f3, f4 = struct.unpack("<IIIII", b[:20])
    return f"{os.path.basename(path)}: len={len(b)} full={full} ds={ds} f3={f3} full-20={full-20} diff={f3-(full-20)} f4=0x{f4:08x}"


def tags(path):
    b = open(path, "rb").read()
    if b[:4] != b"3gmI":
        return None
    full = struct.unpack("<I", b[4:8])[0]
    off = 20
    out = []
    while off + 12 <= full:
        m, t, d = struct.unpack("<III", b[off:off + 12])
        out.append((struct.pack(">I", m).decode("ascii", "replace"), t, d))
        if t < 12:
            break
        off += t
    return out


for comp in ("iBSS", "iBEC"):
    base = os.path.join(DFU, comp + ".n90ap.RELEASE.dfu")
    print("=" * 20, comp)
    for suffix in ("", ".orig", ".dec", ".dec.p"):
        p = base + suffix
        if os.path.exists(p):
            print("  ", hdr(p))
            t = tags(p)
            if t:
                print("      tags:", t)
    ours = os.path.join(WORK, comp + ".pwned")
    print("  ", hdr(ours))
    print("      tags:", tags(ours))
    # compare patched plaintext (jar .dec.p DATA) with ours
    for label, p in (("jar.dec.p", base + ".dec.p"), ("jar.dec", base + ".dec"),
                     ("jar.final", base), ("ours", ours)):
        try:
            b = open(p, "rb").read()
            # extract DATA tag data
            full = struct.unpack("<I", b[4:8])[0]
            off = 20
            data = None
            while off + 12 <= full:
                m, t, d = struct.unpack("<III", b[off:off + 12])
                if b[off:off + 4] == b"ATAD":
                    data = b[off + 12:off + 12 + d]
                    break
                off += t
            if data is not None:
                import hashlib
                print(f"    {label}: data_len={len(data)} sha1={hashlib.sha1(data).hexdigest()[:16]} head={data[:8].hex()}")
        except Exception as exc:  # noqa: BLE001
            print(f"    {label}: err {exc}")
