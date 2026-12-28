"""纯标准库的 AES-128/192/256（ECB/CBC）。

A4 的 iBSS/iBEC/kernelcache/ramdisk 密钥是 32 字节（AES-256），早期设备
是 16 字节（AES-128），xpwntool 按 key 长度自动选择。这里自带一份实现
（FIPS-197），避免依赖 cryptography / pycryptodome。
"""

from __future__ import annotations


def _build_sbox():
    sbox = [0] * 256
    p = q = 1
    while True:
        # p *= 3, q /= 3 (在 GF(2^8) 上)
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ \
            ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


SBOX = _build_sbox()
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x1B) & 0xFF if a & 0x100 else a


def _mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


class AES:
    """AES 分组密码；key 长度 16/24/32 字节。"""

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES 密钥长度必须是 16/24/32 字节")
        self.rounds = len(key) // 4 + 6
        self.round_keys = self._expand(key)

    @staticmethod
    def _expand(key: bytes):
        nk = len(key) // 4
        rounds = nk + 6
        total_words = 4 * (rounds + 1)
        words = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
        for i in range(nk, total_words):
            temp = list(words[i - 1])
            if i % nk == 0:
                temp = temp[1:] + temp[:1]
                temp = [SBOX[b] for b in temp]
                temp[0] ^= RCON[i // nk - 1]
            elif nk > 6 and i % nk == 4:
                temp = [SBOX[b] for b in temp]
            words.append([words[i - nk][j] ^ temp[j] for j in range(4)])
        return [sum(words[r * 4:(r + 1) * 4], []) for r in range(rounds + 1)]

    def encrypt_block(self, block: bytes) -> bytes:
        state = [b ^ k for b, k in zip(block, self.round_keys[0])]
        for rnd in range(1, self.rounds + 1):
            state = [SBOX[b] for b in state]
            # ShiftRows（状态按列主序存放：state[c*4+r]）
            state = [state[0], state[5], state[10], state[15],
                     state[4], state[9], state[14], state[3],
                     state[8], state[13], state[2], state[7],
                     state[12], state[1], state[6], state[11]]
            if rnd != self.rounds:
                mixed = []
                for c in range(4):
                    a0, a1, a2, a3 = state[c * 4:c * 4 + 4]
                    mixed += [
                        _mul(a0, 2) ^ _mul(a1, 3) ^ a2 ^ a3,
                        a0 ^ _mul(a1, 2) ^ _mul(a2, 3) ^ a3,
                        a0 ^ a1 ^ _mul(a2, 2) ^ _mul(a3, 3),
                        _mul(a0, 3) ^ a1 ^ a2 ^ _mul(a3, 2),
                    ]
                state = mixed
            state = [b ^ k for b, k in zip(state, self.round_keys[rnd])]
        return bytes(state)

    def decrypt_block(self, block: bytes) -> bytes:
        state = [b ^ k for b, k in zip(block, self.round_keys[self.rounds])]
        for rnd in range(self.rounds - 1, -1, -1):
            state = [state[0], state[13], state[10], state[7],
                     state[4], state[1], state[14], state[11],
                     state[8], state[5], state[2], state[15],
                     state[12], state[9], state[6], state[3]]
            state = [INV_SBOX[b] for b in state]
            state = [b ^ k for b, k in zip(state, self.round_keys[rnd])]
            if rnd != 0:
                mixed = []
                for c in range(4):
                    a0, a1, a2, a3 = state[c * 4:c * 4 + 4]
                    mixed += [
                        _mul(a0, 14) ^ _mul(a1, 11) ^ _mul(a2, 13) ^ _mul(a3, 9),
                        _mul(a0, 9) ^ _mul(a1, 14) ^ _mul(a2, 11) ^ _mul(a3, 13),
                        _mul(a0, 13) ^ _mul(a1, 9) ^ _mul(a2, 14) ^ _mul(a3, 11),
                        _mul(a0, 11) ^ _mul(a1, 13) ^ _mul(a2, 9) ^ _mul(a3, 14),
                    ]
                state = mixed
        return bytes(state)


def cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(data) % 16:
        raise ValueError("CBC 输入必须是 16 字节的整数倍")
    fast = _fast_cipher(key, iv, encrypt=True)
    if fast is not None:
        return fast.update(data) + fast.finalize()
    cipher = AES(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[off:off + 16], prev))
        prev = cipher.encrypt_block(block)
        out += prev
    return bytes(out)


def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(data) % 16:
        raise ValueError("CBC 输入必须是 16 字节的整数倍")
    fast = _fast_cipher(key, iv, encrypt=False)
    if fast is not None:
        return fast.update(data) + fast.finalize()
    cipher = AES(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        block = data[off:off + 16]
        plain = cipher.decrypt_block(block)
        out += bytes(a ^ b for a, b in zip(plain, prev))
        prev = block
    return bytes(out)


def _fast_cipher(key: bytes, iv: bytes, encrypt: bool):
    """优先用打包的 cryptography（C 实现，快 100 倍以上）。"""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        return None
    try:
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        return cipher.encryptor() if encrypt else cipher.decryptor()
    except Exception:  # noqa: BLE001  极旧版本不支持某些 key 长度时退回纯 Python
        return None


# 兼容旧名字
AES128 = AES
