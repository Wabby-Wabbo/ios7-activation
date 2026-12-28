"""把 paramiko 及其依赖打包进 ../vendor（离线自包含，不依赖 pip）。

背景：本机 pip 会失败，因为 pip 在 tempfile.mkdtemp 建的目录里写文件会被
Windows 权限拒绝（该目录没有当前用户的可写项）。这里改成：
  * 用 urllib 直接下载 wheel（优先清华镜像，回退 PyPI）
  * 用 zipfile 解包到固定目录 vendor/（os.makedirs 创建的目录权限正常）
"""
from __future__ import annotations

import io
import json
import os
import re
import socket
import sys
import time
import urllib.parse
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VENDOR = os.path.join(ROOT, "vendor")

PACKAGES = ["paramiko", "cffi", "pycparser", "cryptography", "bcrypt", "pynacl", "invoke", "pyusb"]
MIRROR = "https://pypi.tuna.tsinghua.edu.cn/simple/{pkg}/"
UA = {"User-Agent": "ios7bypass-vendor/2.0"}

socket.setdefaulttimeout(25)


def http_get(url: str, retries: int = 3) -> bytes:
    last = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req) as resp:
                return resp.read()
        except Exception as exc:  # noqa: BLE001
            last = exc
            print(f"    重试 {attempt}/{retries}: {exc}")
            time.sleep(1.5 * attempt)
    raise RuntimeError(f"下载失败: {url} ({last})")


def wheel_score(name: str) -> int:
    """越大越优先；不兼容返回 -1。"""
    if not name.endswith(".whl"):
        return -1
    base = os.path.basename(name)
    if "py3-none-any" in base:
        return 100
    if "cp312" in base and "win_amd64" in base:
        return 90
    if "abi3" in base and "win_amd64" in base:
        return 80
    if "win_amd64" in base:
        return 50
    return -1


def candidates_from_mirror(pkg: str) -> list[str]:
    html = http_get(MIRROR.format(pkg=pkg)).decode("utf-8", "replace")
    hrefs = re.findall(r'href="([^"#]+\.whl)', html)
    base = MIRROR.format(pkg=pkg)
    return [urllib.parse.urljoin(base, href) for href in hrefs]


def candidates_from_pypi(pkg: str) -> list[str]:
    data = json.loads(http_get(f"https://pypi.org/pypi/{pkg}/json"))
    return [f["url"] for f in data.get("urls", []) if f["filename"].endswith(".whl")]


def version_of(url: str) -> tuple:
    base = os.path.basename(urllib.parse.urlparse(url).path)
    parts = base.split("-")
    if len(parts) < 2:
        return (0,)
    numbers = []
    for piece in re.split(r"[.]", parts[1]):
        match = re.match(r"(\d+)", piece)
        numbers.append(int(match.group(1)) if match else 0)
    return tuple(numbers)


def choose(urls: list[str]) -> str | None:
    """优先最新版本；同版本里优先 cp312 / abi3 轮子。"""
    best = None
    best_key = None
    for url in urls:
        score = wheel_score(url)
        if score < 0:
            continue
        key = (version_of(url), score)
        if best_key is None or key > best_key:
            best, best_key = url, key
    return best


def already_installed(pkg: str) -> bool:
    marker = os.path.join(VENDOR, pkg.replace("-", "_"))
    if pkg == "pynacl":
        marker = os.path.join(VENDOR, "nacl")
    if pkg == "cryptography":
        return os.path.isdir(os.path.join(VENDOR, "cryptography")) and \
            any(f.startswith("cryptography-") for f in os.listdir(VENDOR) if f.endswith(".dist-info"))
    return os.path.isdir(marker)


def install(pkg: str) -> bool:
    if already_installed(pkg):
        print(f"[{pkg}] 已存在，跳过")
        return True
    for source, getter in (("清华镜像", candidates_from_mirror), ("PyPI", candidates_from_pypi)):
        try:
            print(f"[{pkg}] 从{source}获取文件列表 ...")
            url = choose(getter(pkg))
        except Exception as exc:  # noqa: BLE001
            print(f"  {source}失败: {exc}")
            continue
        if not url:
            print(f"  {source}没有合适的 wheel")
            continue
        print(f"  下载 {os.path.basename(url)} ...")
        try:
            blob = http_get(url)
        except Exception as exc:  # noqa: BLE001
            print(f"  下载失败: {exc}")
            continue
        os.makedirs(VENDOR, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            zf.extractall(VENDOR)
        print(f"  解包完成（{len(blob) // 1024} KiB）")
        return True
    return False


def main() -> int:
    os.makedirs(VENDOR, exist_ok=True)
    ok = True
    for pkg in PACKAGES:
        try:
            if not install(pkg):
                ok = False
        except Exception as exc:  # noqa: BLE001
            print(f"[{pkg}] 失败: {exc}")
            ok = False
    sys.path.insert(0, VENDOR)
    try:
        import paramiko
        print(f"\nOK: paramiko {paramiko.__version__} 可用")
        import cryptography
        print(f"OK: cryptography {cryptography.__version__} 可用")
    except Exception as exc:  # noqa: BLE001
        print(f"\nFAIL: 导入校验失败: {exc}")
        return 1
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
