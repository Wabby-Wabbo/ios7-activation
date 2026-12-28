"""UDIF（.dmg）容器读写。

iOS 的 restore ramdisk 是一个 DMG：尾部 512 字节是 ``koly`` 头，里面用
XML plist 描述压缩块（blkx）。jar 里的 hfslib 直接把它当 HFS+ 卷打开，
这里则拆成两步：``load_container`` 解出裸 HFS+ 镜像，``build_container``
把修改后的镜像重新压成一个单块的 DMG。
"""

from __future__ import annotations

import plistlib
import struct
import zlib

KOLY_SIZE = 512
BLKX_HEADER = 200
RUN_SIZE = 40

CHUNK_ZERO = 0x00000000
CHUNK_RAW = 0x00000001
CHUNK_IGNORE = 0x00000002
CHUNK_ZLIB = 0x80000005
CHUNK_BZIP2 = 0x80000006
CHUNK_ADC = 0x80000007
CHUNK_END = 0xFFFFFFFF


class DmgError(Exception):
    pass


def is_koly(blob: bytes) -> bool:
    return len(blob) >= KOLY_SIZE and blob[-KOLY_SIZE:-KOLY_SIZE + 4] == b"koly"


def parse_koly(blob: bytes) -> dict:
    koly = blob[-KOLY_SIZE:]
    if koly[:4] != b"koly":
        raise DmgError("不是 UDIF/DMG 文件（没有 koly 尾块）")
    fields = {}
    fields["version"] = struct.unpack_from(">I", koly, 4)[0]
    fields["header_size"] = struct.unpack_from(">I", koly, 8)[0]
    fields["flags"] = struct.unpack_from(">I", koly, 12)[0]
    fields["running_data_fork_offset"] = struct.unpack_from(">Q", koly, 16)[0]
    fields["data_fork_offset"] = struct.unpack_from(">Q", koly, 24)[0]
    fields["data_fork_length"] = struct.unpack_from(">Q", koly, 32)[0]
    fields["rsrc_fork_offset"] = struct.unpack_from(">Q", koly, 40)[0]
    fields["rsrc_fork_length"] = struct.unpack_from(">Q", koly, 48)[0]
    fields["segment_number"] = struct.unpack_from(">I", koly, 56)[0]
    fields["segment_count"] = struct.unpack_from(">I", koly, 60)[0]
    fields["xml_offset"] = struct.unpack_from(">Q", koly, 216)[0]
    fields["xml_length"] = struct.unpack_from(">Q", koly, 224)[0]
    fields["image_variant"] = struct.unpack_from(">I", koly, 488)[0]
    fields["sector_count"] = struct.unpack_from(">Q", koly, 492)[0]
    return fields


def parse_blkx(data: bytes) -> list[dict]:
    if data[:4] != b"mish":
        raise DmgError("blkx 数据块缺少 'mish' 头")
    sector_number, sector_count, data_offset = struct.unpack_from(">QQQ", data, 8)
    num_runs = struct.unpack_from(">I", data, 36)[0]
    runs = []
    for i in range(num_runs):
        off = BLKX_HEADER + i * RUN_SIZE
        if off + RUN_SIZE > len(data):
            raise DmgError("blkx run 表越界")
        ctype, _comment, run_sector, run_count, comp_off, comp_len = struct.unpack_from(">IIQQQQ", data, off)
        runs.append({
            "type": ctype,
            "sector": run_sector,
            "count": run_count,
            "offset": comp_off,
            "length": comp_len,
        })
        if ctype == CHUNK_END:
            break
    return [{"sector_number": sector_number, "sector_count": sector_count,
             "data_offset": data_offset, "runs": runs}]


def load_container(blob: bytes, log=None) -> tuple[bytes, dict]:
    """返回（裸卷数据, 元信息）。如果本来就是裸 HFS+ 则原样返回。"""
    if not is_koly(blob):
        return blob, {"container": "raw"}
    koly = parse_koly(blob)
    xml = blob[koly["xml_offset"]:koly["xml_offset"] + koly["xml_length"]]
    try:
        plist = plistlib.loads(xml)
    except Exception as exc:
        raise DmgError(f"无法解析 DMG 的 XML plist: {exc}") from exc
    blkx_list = (plist.get("resource-fork") or plist.get("resourceFork") or {}).get("blkx", [])
    if not blkx_list:
        raise DmgError("DMG 里没有 blkx（可能是 RAW/ISO 类型，不支持）")
    data_base = koly["data_fork_offset"]
    total_sectors = 0
    for entry in blkx_list:
        total_sectors += parse_blkx(entry["Data"])[0]["sector_count"]
    volume = bytearray(total_sectors * 512)
    for entry in blkx_list:
        blkx = parse_blkx(entry["Data"])[0]
        for run in blkx["runs"]:
            if run["type"] == CHUNK_END:
                break
            target = run["sector"] * 512
            length = run["count"] * 512
            if run["type"] in (CHUNK_ZERO, CHUNK_IGNORE):
                continue
            payload = blob[data_base + run["offset"]: data_base + run["offset"] + run["length"]]
            if run["type"] == CHUNK_RAW:
                chunk = payload
            elif run["type"] == CHUNK_ZLIB:
                chunk = zlib.decompress(payload, -15)
            elif run["type"] == CHUNK_BZIP2:
                import bz2
                chunk = bz2.decompress(payload)
            elif run["type"] == CHUNK_ADC:
                chunk = _adc_decompress(payload)
            else:
                raise DmgError(f"不支持的 DMG 块类型: 0x{run['type']:08x}")
            if len(chunk) > length:
                chunk = chunk[:length]
            volume[target:target + len(chunk)] = chunk
    if log:
        log.trace(f"DMG 解包完成：{len(volume)} 字节裸卷，{len(blkx_list)} 个 blkx")
    return bytes(volume), {"container": "udif", "koly": koly, "blkx": blkx_list}


def _adc_decompress(data: bytes) -> bytes:  # 极少见；只做占位
    raise DmgError("ADC 压缩的 DMG 暂不支持")


def _make_blkx(compressed: bytes, raw_size: int) -> bytes:
    sector_count = (raw_size + 511) // 512
    header = bytearray(BLKX_HEADER)
    header[0:4] = b"mish"
    struct.pack_into(">I", header, 4, 1)
    struct.pack_into(">QQQ", header, 8, 0, sector_count, 0)
    struct.pack_into(">II", header, 32, 0, 2)  # buffersNeeded=0, blockDescriptors=2
    run = struct.pack(">IIQQQQ", CHUNK_ZLIB, 0, 0, sector_count, 0, len(compressed))
    end = struct.pack(">IIQQQQ", CHUNK_END, 0, 0, 0, 0, 0)
    return bytes(header) + run + end


def build_container(raw: bytes, *, sector_count: int | None = None) -> bytes:
    """把裸 HFS+ 镜像压成单块 UDZO DMG（与 jar 的 hfslib 输出等价）。"""
    if is_koly(raw):
        return raw
    # DMG 的 zlib 块是裸 deflate 流（没有 zlib 头），wbits 必须为 -15
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    compressed = compressor.compress(raw) + compressor.flush()
    sectors = sector_count if sector_count is not None else (len(raw) + 511) // 512
    blkx = _make_blkx(compressed, len(raw))
    name = b"Apple_HFS"
    blkx_entry = {
        "Attributes": "0",
        "CFName": name.decode(),
        "Data": blkx,
        "ID": "0",
        "Name": name.decode(),
    }
    plist = {"resource-fork": {"blkx": [blkx_entry]}}
    xml = plistlib.dumps(plist, fmt=plistlib.FMT_XML, sort_keys=False)

    data_offset = 0
    xml_offset = len(compressed)
    koly = bytearray(KOLY_SIZE)
    koly[0:4] = b"koly"
    struct.pack_into(">I", koly, 4, 4)
    struct.pack_into(">I", koly, 8, KOLY_SIZE)
    struct.pack_into(">I", koly, 12, 1)
    struct.pack_into(">Q", koly, 16, 0)
    struct.pack_into(">Q", koly, 24, data_offset)
    struct.pack_into(">Q", koly, 32, len(compressed))
    struct.pack_into(">Q", koly, 40, 0)
    struct.pack_into(">Q", koly, 48, 0)
    struct.pack_into(">I", koly, 56, 1)
    struct.pack_into(">I", koly, 60, 1)
    # segmentID 用 16 字节的固定值
    koly[64:80] = bytes.fromhex("00000000000000000000000000000000")
    struct.pack_into(">I", koly, 80, 2)   # data fork checksum type = CRC32
    struct.pack_into(">I", koly, 84, 32)  # checksum size
    struct.pack_into(">Q", koly, 216, xml_offset)
    struct.pack_into(">Q", koly, 224, len(xml))
    struct.pack_into(">I", koly, 488, 1)
    struct.pack_into(">Q", koly, 492, sectors)
    return compressed + xml + bytes(koly)
