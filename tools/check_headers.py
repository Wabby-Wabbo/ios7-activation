import glob
import os
import struct
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IPSW = r"C:\Users\admin\iPhone3,1_7.0.4_11B554a_Restore.ipsw"


def show(name, b):
    if len(b) >= 20 and b[:4] == b"3gmI":
        magic, full, ds, f3, f4 = struct.unpack("<IIIII", b[:20])
        print(f"{name}: len={len(b)} full={full} ds={ds} f3={f3} full-20={full-20} diff={f3-(full-20)} f4=0x{f4:08x}")
    else:
        print(f"{name}: not img3 magic={b[:4]!r} len={len(b)}")


z = zipfile.ZipFile(IPSW)
print("entries:", z.namelist())
for n in z.namelist():
    if n.lower().endswith((".img3", ".dfu", ".dmg")):
        show(n.split("/")[-1], z.read(n))
print("--- work ---")
for p in glob.glob(os.path.join(ROOT, "work", "*")):
    b = open(p, "rb").read()
    show(os.path.basename(p), b)
