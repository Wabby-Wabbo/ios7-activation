"""xpwn 的 LZSS（Apple kernelcache 的 complzss 格式）移植。

对应 ``ipsw-patch/lzss.c`` 与 ``ipsw-patch/lzssfile.c``（msftguy/xpwn）：

    CompHeader（大端，20 字节）::

        uint32 signature        // 'comp'
        uint32 compression_type // 'lzss'
        uint32 checksum         // 解压数据的 Adler-32
        uint32 length_uncompressed
        uint32 length_compressed
        uint8  data[length_compressed]   // Okumura LZSS 流
        ...（原始镜像里可能有少量尾部字节，重建时保留）

内核 IMG3 的 DATA 解密后就是 CompHeader + LZSS 流。必须解压后打补丁、
再压缩回去；直接补丁压缩流只会产生无意义的改动。
"""

from __future__ import annotations

import struct

COMP_SIGNATURE = 0x636F6D70  # 'comp'
LZSS_SIGNATURE = 0x6C7A7373  # 'lzss'
HEADER = struct.Struct(">IIIII")
# xpwn 的 CompHeader 实际是 0x180 字节（20 字节字段 + 0x16C 零填充），
# LZSS 流从 0x180 开始。原始 kernelcache 与 jar 重建后的文件都符合这个布局。
COMP_HEADER_SIZE = 0x180

N = 4096
F = 18
THRESHOLD = 2
NIL = N


class LzssError(Exception):
    pass


def adler32(data: bytes) -> int:
    """xpwn 的 lzadler32（标准 Adler-32）。"""
    s1 = 1
    s2 = 0
    base = 65521
    for byte in data:
        s1 = (s1 + byte) % base
        s2 = (s2 + s1) % base
    return (s2 << 16) | s1


def decompress_lzss(src: bytes) -> bytes:
    text_buf = bytearray(N + F - 1)
    for i in range(N - F):
        text_buf[i] = 0x20
    r = N - F
    flags = 0
    out = bytearray()
    pos = 0
    end = len(src)
    while True:
        flags >>= 1
        if (flags & 0x100) == 0:
            if pos >= end:
                break
            flags = src[pos] | 0xFF00
            pos += 1
        if flags & 1:
            if pos >= end:
                break
            c = src[pos]
            pos += 1
            out.append(c)
            text_buf[r] = c
            r = (r + 1) & (N - 1)
        else:
            if pos + 1 >= end:
                break
            i = src[pos]
            j = src[pos + 1]
            pos += 2
            i |= (j & 0xF0) << 4
            j = (j & 0x0F) + THRESHOLD
            for k in range(j + 1):
                c = text_buf[(i + k) & (N - 1)]
                out.append(c)
                text_buf[r] = c
                r = (r + 1) & (N - 1)
    return bytes(out)


def _init_state(text_buf, lchild, rchild, parent):
    for i in range(N - F):
        text_buf[i] = 0x20
    for i in range(N + 1, N + 257):
        rchild[i] = NIL
    for i in range(N):
        parent[i] = NIL


def _insert_node(text_buf, lchild, rchild, parent, r):
    """返回 (match_position, match_length)。"""
    cmp = 1
    key_off = r
    p = N + 1 + text_buf[key_off]
    rchild[r] = NIL
    lchild[r] = NIL
    match_length = 0
    match_position = 0
    while True:
        if cmp >= 0:
            if rchild[p] != NIL:
                p = rchild[p]
            else:
                rchild[p] = r
                parent[r] = p
                return match_position, match_length
        else:
            if lchild[p] != NIL:
                p = lchild[p]
            else:
                lchild[p] = r
                parent[r] = p
                return match_position, match_length
        i = 1
        while i < F:
            cmp = text_buf[key_off + i] - text_buf[p + i]
            if cmp != 0:
                break
            i += 1
        if i > match_length:
            match_position = p
            match_length = i
            if match_length >= F:
                break
    parent[r] = parent[p]
    lchild[r] = lchild[p]
    rchild[r] = rchild[p]
    parent[lchild[p]] = r
    parent[rchild[p]] = r
    if rchild[parent[p]] == p:
        rchild[parent[p]] = r
    else:
        lchild[parent[p]] = r
    parent[p] = NIL
    return match_position, match_length


def _delete_node(lchild, rchild, parent, p):
    if parent[p] == NIL:
        return
    if rchild[p] == NIL:
        q = lchild[p]
    elif lchild[p] == NIL:
        q = rchild[p]
    else:
        q = lchild[p]
        if rchild[q] != NIL:
            while rchild[q] != NIL:
                q = rchild[q]
            rchild[parent[q]] = lchild[q]
            parent[lchild[q]] = parent[q]
            lchild[q] = lchild[p]
            parent[lchild[p]] = q
        rchild[q] = rchild[p]
        parent[rchild[p]] = q
    parent[q] = parent[p]
    if rchild[parent[p]] == p:
        rchild[parent[p]] = q
    else:
        lchild[parent[p]] = q
    parent[p] = NIL


def compress_lzss(src: bytes) -> bytes:
    """Okumura LZSS 压缩，逐行对应 xpwn 的 compress_lzss。"""
    text_buf = bytearray(N + F - 1)
    lchild = [0] * (N + 1)
    rchild = [0] * (N + 257)
    parent = [0] * (N + 1)
    _init_state(text_buf, lchild, rchild, parent)

    code_buf = bytearray(17)
    code_buf_ptr = 0
    mask = 1
    code_buf[0] = 0
    code_buf_ptr = 1

    out = bytearray()
    s = 0
    r = N - F
    pos = 0
    end = len(src)
    length = 0
    while length < F and pos < end:
        text_buf[r + length] = src[pos]
        pos += 1
        length += 1
    if length == 0:
        return b""

    for i in range(1, F + 1):
        _insert_node(text_buf, lchild, rchild, parent, r - i)
    match_position, match_length = _insert_node(text_buf, lchild, rchild, parent, r)

    while True:
        if match_length > length:
            match_length = length
        if match_length <= THRESHOLD:
            match_length = 1
            code_buf[0] |= mask
            code_buf[code_buf_ptr] = text_buf[r]
            code_buf_ptr += 1
        else:
            code_buf[code_buf_ptr] = match_position & 0xFF
            code_buf_ptr += 1
            code_buf[code_buf_ptr] = (((match_position >> 4) & 0xF0)
                                      | (match_length - (THRESHOLD + 1)))
            code_buf_ptr += 1
        mask = (mask << 1) & 0xFF
        if mask == 0:
            out += code_buf[:code_buf_ptr]
            code_buf[0] = 0
            code_buf_ptr = 1
            mask = 1
        last_match_length = match_length
        i = 0
        while i < last_match_length and pos < end:
            _delete_node(lchild, rchild, parent, s)
            c = src[pos]
            pos += 1
            text_buf[s] = c
            if s < F - 1:
                text_buf[s + N] = c
            s = (s + 1) & (N - 1)
            r = (r + 1) & (N - 1)
            match_position, match_length = _insert_node(text_buf, lchild, rchild, parent, r)
            i += 1
        # C: while (i++ < last_match_length) { ...; if (--len) insert_node(r); }
        while i < last_match_length:
            i += 1
            _delete_node(lchild, rchild, parent, s)
            s = (s + 1) & (N - 1)
            r = (r + 1) & (N - 1)
            length -= 1
            if length != 0:
                match_position, match_length = _insert_node(
                    text_buf, lchild, rchild, parent, r)
        if length <= 0:
            break
    if code_buf_ptr > 1:
        out += code_buf[:code_buf_ptr]
    return bytes(out)


def compress_lzss_fast(src: bytes) -> bytes:
    """输出同样合法的 LZSS 流的快速编码器（3 字节哈希 + 最近位置贪心匹配）。

    不追求与 xpwn 的树搜索逐字节一致，只要解压结果等于输入即可；对 14.5MB
    内核，纯 Python 的树搜索要跑很多分钟，这个版本是秒级到几十秒级。
    """
    n = len(src)
    if n == 0:
        return b""
    out = bytearray()
    flags = 0
    flag_bits = 0
    group = bytearray()
    last: dict[int, list[int]] = {}

    def add(pos: int) -> None:
        if pos + 3 <= n:
            key = src[pos] | (src[pos + 1] << 8) | (src[pos + 2] << 16)
            lst = last.get(key)
            if lst is None:
                last[key] = [pos]
            else:
                lst.append(pos)
                if len(lst) > 8:
                    del lst[0]

    p = 0
    while p < n:
        best_len = 0
        best_q = -1
        if p + 3 <= n:
            key = src[p] | (src[p + 1] << 8) | (src[p + 2] << 16)
            lst = last.get(key)
            if lst:
                maxlen = min(F, n - p)
                for q in reversed(lst):
                    if p - q >= N:
                        break
                    length = 3
                    while length < maxlen and src[q + length] == src[p + length]:
                        length += 1
                    if length > best_len:
                        best_len = length
                        best_q = q
                        if best_len == maxlen:
                            break
        if best_len >= THRESHOLD + 1:
            i = (N - F + best_q) & (N - 1)
            group.append(i & 0xFF)
            group.append(((i >> 4) & 0xF0) | (best_len - (THRESHOLD + 1)))
            for k in range(p, p + best_len):
                add(k)
            p += best_len
        else:
            flags |= 1 << flag_bits
            group.append(src[p])
            add(p)
            p += 1
        flag_bits += 1
        if flag_bits == 8:
            out.append(flags)
            out.extend(group)
            flags = 0
            flag_bits = 0
            group = bytearray()
    if flag_bits:
        out.append(flags)
        out.extend(group)
    return bytes(out)


def is_comp(data: bytes) -> bool:
    return len(data) >= COMP_HEADER_SIZE and struct.unpack(">I", data[:4])[0] == COMP_SIGNATURE


def expand(data: bytes) -> tuple[bytes, bytes, bytes]:
    """把一个 complzss 载荷解成 (明文, 0x180 字节头部, 尾部字节)。"""
    if not is_comp(data):
        raise LzssError("不是 complzss 载荷")
    sig, kind, checksum, length_uncompressed, length_compressed = HEADER.unpack_from(data, 0)
    if kind != LZSS_SIGNATURE:
        raise LzssError(f"不支持的压缩类型：0x{kind:08x}")
    header = data[:COMP_HEADER_SIZE]
    body = data[COMP_HEADER_SIZE:COMP_HEADER_SIZE + length_compressed]
    plain = decompress_lzss(body)
    # 原始流解出的长度可能比头部记录少几个字节（Apple 的压缩器在结尾少写了
    # 几个零；xpwn 是把输出缓冲按 length_uncompressed 读出来的）。补零对齐，
    # 这样 Adler-32 与头部一致，且与 xpwn/jar 的输出逐字节相同。
    if len(plain) > length_uncompressed:
        raise LzssError(f"解压长度超出：{len(plain)} > {length_uncompressed}")
    if len(plain) < length_uncompressed:
        plain = plain + b"\x00" * (length_uncompressed - len(plain))
    if adler32(plain) != checksum:
        raise LzssError("Adler-32 校验不符")
    trailing = data[COMP_HEADER_SIZE + length_compressed:]
    return plain, header, trailing


def build(plain: bytes, header: bytes | None = None, trailing: bytes = b"") -> bytes:
    """把明文压缩回去，返回 0x180 头部 + LZSS 流 + 尾部。"""
    body = compress_lzss_fast(plain)
    if header is None or len(header) != COMP_HEADER_SIZE:
        header = HEADER.pack(COMP_SIGNATURE, LZSS_SIGNATURE, adler32(plain), len(plain), len(body))
        header = header + b"\x00" * (COMP_HEADER_SIZE - len(header))
    else:
        header = bytearray(header)
        struct.pack_into(">IIIII", header, 0, COMP_SIGNATURE, LZSS_SIGNATURE,
                         adler32(plain), len(plain), len(body))
        header = bytes(header)
    return header + body + trailing
