"""命令行下载 iPhone3,1 iOS 7.0.4 (11B554a) IPSW，带断点续传与 SHA1 校验。

用法：
    python tools/download_ipsw.py [目标目录或文件名]

默认保存到当前目录下的 iPhone3,1_7.0.4_11B554a_Restore.ipsw；
也可传一个目录，或一个完整 .ipsw 路径。已下载的部分会续传，不会重下。
"""
from __future__ import annotations

import hashlib
import os
import sys
import urllib.request

URL = "https://secure-appldnld.apple.com/iOS7/031-1831.20131114.P3wE4/iPhone3,1_7.0.4_11B554a_Restore.ipsw"
SIZE = 1_201_639_929
SHA1 = "964c2e3e152cc4ca3efe4cedbc71aa7b06350555"
FILENAME = "iPhone3,1_7.0.4_11B554a_Restore.ipsw"


def resolve_dest(arg: str | None) -> str:
    if not arg:
        return os.path.join(os.getcwd(), FILENAME)
    if arg.lower().endswith(".ipsw"):
        return arg
    return os.path.join(arg, FILENAME)


def main(argv: list[str]) -> int:
    dest = resolve_dest(argv[1] if len(argv) > 1 else None)
    os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
    existing = os.path.getsize(dest) if os.path.isfile(dest) else 0
    if existing >= SIZE:
        print(f"文件已存在且大小完整：{dest}")
        return verify(dest)

    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0)"}
    if 0 < existing < SIZE:
        headers["Range"] = f"bytes={existing}-"
        print(f"断点续传：从 {existing // 1048576} MiB 继续")
    req = urllib.request.Request(URL, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        mode = "ab" if existing else "wb"
        total = existing
        with open(dest, mode) as fp:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                fp.write(chunk)
                total += len(chunk)
                pct = total * 100 // SIZE
                print(f"\r下载中 {total // 1048576}/{SIZE // 1048576} MiB ({pct}%)   ",
                      end="", flush=True)
    print()
    if total != SIZE:
        print(f"警告：下载大小 {total} != 预期 {SIZE}，可能被中断；重新运行可续传。")
        return 1
    return verify(dest)


def verify(dest: str) -> int:
    print("校验 SHA1（约 1 分钟）...")
    hasher = hashlib.sha1()
    with open(dest, "rb") as fp:
        while True:
            chunk = fp.read(1 << 22)
            if not chunk:
                break
            hasher.update(chunk)
    digest = hasher.hexdigest()
    if digest.lower() != SHA1.lower():
        print(f"SHA1 不匹配！\n  实际 {digest}\n  预期 {SHA1}")
        print("文件可能损坏，请删除后重新下载。")
        return 1
    print(f"OK 下载并校验完成：{dest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
