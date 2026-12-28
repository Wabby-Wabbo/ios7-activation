"""Apple IMG3 容器：解析、解密、打补丁后重新加密。

对应 jar 里的 native 方法 ``process_img3_file(src, dst, tmpl, iv, key)``
（xpwn 的 xpwntool_enc_dec）。

IMG3 布局（小端）::

    struct img3_header {
        uint32 magic;      // 'Img3' == 0x496D6733
        uint32 fullSize;   // 整个文件的长度
        uint32 dataSize;   // 第一个明文 tag（通常是 TYPE）之后的数据?
        uint8  data[20];   // SIG CHECK AREA / rom 版本信息
    };
    tag { uint32 magic; uint32 totalLen; uint8 data[totalLen-12]; }

DATA / KBAG / SHSH / CERT / SEPO / TYPE / BORD / ECID 均为 tag 的 magic。
固件内容放在 DATA tag 内（AES-128-CBC 加密，密钥见 The iPhone Wiki）。
"""

from __future__ import annotations

import struct

from . import aes

IMG3_MAGIC = 0x496D6733
HEADER_SIZE = 0x14


class Img3Error(Exception):
    pass


class Tag:
    __slots__ = ("magic", "data", "data_len")

    def __init__(self, magic: int, data: bytes, data_len: int | None = None):
        self.magic = magic
        self.data = data
        self.data_len = len(data) if data_len is None else data_len

    @property
    def name(self) -> str:
        return struct.pack(">I", self.magic).decode("ascii", "replace")

    def encode(self) -> bytes:
        total = self.data_len + 12
        pad = (-total) % 4
        # tag 头是 12 字节：magic / totalLength / dataLength
        return struct.pack("<III", self.magic, total + pad, self.data_len) + self.data + b"\x00" * pad


def _tag_magic(name: str) -> int:
    return struct.unpack(">I", name.encode("ascii"))[0]


DATA_TAG = _tag_magic("DATA")
KBAG_TAG = _tag_magic("KBAG")


class Img3:
    def __init__(self, header: bytes, tags: list[Tag], trailing: bytes = b""):
        if len(header) != HEADER_SIZE:
            raise Img3Error("IMG3 头部长度错误")
        self.header = header
        self.tags = tags
        self.trailing = trailing

    # ------------------------------------------------------------------ 解析
    @classmethod
    def parse(cls, blob: bytes) -> "Img3":
        if len(blob) < HEADER_SIZE:
            raise Img3Error("文件太小，不是 IMG3")
        magic, full_size, _data_size = struct.unpack("<III", blob[:12])
        if magic != IMG3_MAGIC:
            raise Img3Error(f"不是 IMG3（magic=0x{magic:08x}）")
        if full_size > len(blob):
            raise Img3Error("IMG3 fullSize 大于文件长度，文件被截断")
        end = full_size if full_size else len(blob)
        off = HEADER_SIZE
        tags: list[Tag] = []
        while off + 12 <= end:
            tag_magic, total, data_len = struct.unpack("<III", blob[off:off + 12])
            if total < 12 or off + total > end or data_len > total - 12:
                break
            payload = blob[off + 12:off + 12 + data_len]
            tags.append(Tag(tag_magic, payload, data_len))
            off += total
        return cls(blob[:HEADER_SIZE], tags, blob[end:])

    # ------------------------------------------------------------------ 序列化
    def encode(self) -> bytes:
        body = b"".join(tag.encode() for tag in self.tags)
        full = HEADER_SIZE + len(body)
        header = bytearray(self.header)
        # 偏移 0x04 fullSize 和 0x08 的 dataSize 随文件长度更新；偏移 0x0C 的
        # sigCheckArea 在 xpwn（jar 的 xpwntool）里保持原镜像的值不动。iBSS/iBEC
        # 的长度没变，三者恰好都等于 fullSize-0x14；但 kernelcache/ramdisk 长度
        # 变化后，如果把 0x0C 也改成新的 fullSize-0x14，iBEC 会拒绝加载（bootx
        # 后停在恢复模式不启动）。
        struct.pack_into("<II", header, 4, full, full - HEADER_SIZE)
        return bytes(header) + body + self.trailing

    # ------------------------------------------------------------------ 访问
    def find(self, name: str) -> Tag | None:
        magic = _tag_magic(name)
        for tag in self.tags:
            if tag.magic == magic:
                return tag
        return None

    def find_all(self, name: str) -> list[Tag]:
        magic = _tag_magic(name)
        return [tag for tag in self.tags if tag.magic == magic]

    @property
    def data_tag(self) -> Tag:
        tag = self.find("DATA")
        if tag is None:
            raise Img3Error("IMG3 中没有 DATA tag")
        return tag

    # ------------------------------------------------------------------ 加解密
    def decrypt_data(self, key: bytes, iv: bytes) -> bytes:
        tag = self.data_tag
        cipher = tag.data[: len(tag.data) & ~0xF]
        plain = aes.cbc_decrypt(key, iv, cipher)
        return plain + tag.data[len(cipher):]

    def replace_data(self, payload: bytes) -> None:
        """用明文 payload 替换 DATA tag（允许长度变化，fullSize 会重算）。"""
        tag = self.data_tag
        tag.data = payload
        tag.data_len = len(payload)

    def encrypt_data(self, payload: bytes, key: bytes, iv: bytes) -> None:
        """把明文 payload 加密后写回 DATA tag。payload 需与原文等长。"""
        tag = self.data_tag
        cipher_len = len(payload) & ~0xF
        encrypted = aes.cbc_encrypt(key, iv, payload[:cipher_len])
        tag.data = encrypted + payload[cipher_len:]
        tag.data_len = len(tag.data)

    def zero_kbag(self) -> None:
        """把 KBAG 置零（部分工具在重新加密后会这样做）。"""
        for tag in self.find_all("KBAG"):
            tag.data = b"\x00" * len(tag.data)


def is_img3(blob: bytes) -> bool:
    return len(blob) >= 12 and struct.unpack("<I", blob[:4])[0] == IMG3_MAGIC


def decrypt_file(src: bytes, key: bytes | None, iv: bytes | None) -> bytes:
    """对应 jar 的 process_img3_file(..., template=None)。

    没有 key/iv 时只做“原样透传”（WTF 等未加密镜像就是这种用法）。
    """
    if not is_img3(src):
        return src
    image = Img3.parse(src)
    if not key or not iv:
        return src
    plain = image.decrypt_data(key, iv)
    image.replace_data(plain)
    return image.encode()


def encrypt_file(plain_img3: bytes, template: bytes, key: bytes | None, iv: bytes | None) -> bytes:
    """对应 process_img3_file(decrypted, dst, template, iv, key)。

    template 提供非 DATA 的原始 tag（KBAG/SHSH/CERT...），DATA 用明文
    （可能已被 fuzzy_patch 改过）重新加密。

    这里必须**保留模板里每个 tag 的原始字节**（包括 tag 末尾的零填充）：
    xpwntool 的做法是复制原镜像、只替换 DATA tag。丢掉这些填充虽然解析上
    合法，但会让签名字段/sigCheckArea 与镜象结构不一致，iBSS 会拒绝加载
    重新打包的 iBEC（表现为上传成功但设备不跳转）。原始 iBSS 是 65932 字节、
    iBEC 是 283020 字节；按标签重新序列化会各少 132 字节。
    """
    if not key or not iv:
        if is_img3(plain_img3) and is_img3(template):
            plain = Img3.parse(plain_img3)
            return replace_data_in_template(plain.data_tag.data, template, None, None)
        return template
    plain = Img3.parse(plain_img3)
    return replace_data_in_template(plain.data_tag.data, template, key, iv)


def replace_data_in_template(payload: bytes, template: bytes, key: bytes | None,
                             iv: bytes | None) -> bytes:
    """保留模板所有 tag 的原始字节（含填充），只替换 DATA 并用新 payload 重算头部。

    payload 是明文；有 key/iv 时按 IMG3 规则只加密前 ``len & ~0xF`` 字节。
    """
    if not is_img3(template):
        raise Img3Error("模板不是 IMG3")
    header = bytearray(template[:HEADER_SIZE])
    full_size = struct.unpack("<I", template[4:8])[0]
    end = full_size if full_size else len(template)
    body = bytearray()
    off = HEADER_SIZE
    trailing = template[end:]
    replaced = False
    while off + 12 <= end:
        magic, total, data_len = struct.unpack("<III", template[off:off + 12])
        if total < 12 or off + total > end:
            break
        raw_tag = template[off:off + total]
        if magic == DATA_TAG:
            if key and iv:
                cipher_len = len(payload) & ~0xF
                cipher = aes.cbc_encrypt(key, iv, payload[:cipher_len]) + payload[cipher_len:]
            else:
                cipher = payload
            new_total = 12 + len(cipher)
            pad = (-new_total) % 4
            raw_tag = (struct.pack("<III", magic, new_total + pad, len(cipher))
                       + cipher + b"\x00" * pad)
            replaced = True
        body += raw_tag
        off += total
    if not replaced:
        raise Img3Error("模板中没有 DATA tag")
    full = HEADER_SIZE + len(body)
    # 见 Img3.encode：只更新 0x04 fullSize 与 0x08 dataSize，0x0C sigCheckArea
    # 保留模板原值（与 xpwntool 一致）。
    struct.pack_into("<II", header, 4, full, full - HEADER_SIZE)
    return bytes(header) + bytes(body) + trailing
