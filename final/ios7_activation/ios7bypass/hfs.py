"""HFS+ 卷的最小读写实现，用于把 ssh.tar 注入 iOS ramdisk。

对应 jar 里的 hfsdll：``hfslib_open`` / ``hfslib_extend`` / ``hfslib_untar``。
这里做的是：

  * 解析卷头、B 树（catalog）、分配位图、fork 的 extents
  * 按需扩展卷（jar 里是 size += 1.05 * tar 大小）
  * 把 tar 里的文件/目录/符号链接写入 catalog，并从空闲块里分配数据块
  * 重建 catalog B 树（比在原树里插入简单，也不会破坏原有记录）

未在真机验证：写完请用 ``selfcheck()`` 检查，或在 Mac/Linux 上挂载检查。
"""

from __future__ import annotations

import math
import struct
import time

HFS_SIG = b"H+"
HFSX_SIG = b"HX"
ROOT_FOLDER_ID = 2
HFS_EPOCH_OFFSET = 2082844800  # 1904-01-01 到 1970-01-01 的秒数

VOLUME_HEADER_OFFSET = 1024
KIND_LEAF = -1
KIND_INDEX = 0
KIND_HEADER = 1
KIND_MAP = 2


class HfsError(Exception):
    pass


# ---------------------------------------------------------------- 基础工具
def _be16(data: bytes, off: int) -> int:
    return struct.unpack_from(">H", data, off)[0]


def _be32(data: bytes, off: int) -> int:
    return struct.unpack_from(">I", data, off)[0]


def _be64(data: bytes, off: int) -> int:
    return struct.unpack_from(">Q", data, off)[0]


def hfs_time(now: float | None = None) -> int:
    return int((time.time() if now is None else now)) + HFS_EPOCH_OFFSET


def _align2(value: int) -> int:
    return value + (value & 1)


class Fork:
    __slots__ = ("logical_size", "clump_size", "total_blocks", "extents")

    def __init__(self, logical_size: int = 0, clump_size: int = 0,
                 total_blocks: int = 0, extents: list[tuple[int, int]] | None = None):
        self.logical_size = logical_size
        self.clump_size = clump_size
        self.total_blocks = total_blocks
        self.extents = extents or []

    @classmethod
    def parse(cls, data: bytes, off: int) -> "Fork":
        logical = _be64(data, off)
        clump = _be32(data, off + 8)
        blocks = _be32(data, off + 12)
        extents = []
        for i in range(8):
            start, count = struct.unpack_from(">II", data, off + 16 + i * 8)
            if count:
                extents.append((start, count))
        return cls(logical, clump, blocks, extents)

    def encode(self) -> bytes:
        out = bytearray(struct.pack(">QII", self.logical_size, self.clump_size, self.total_blocks))
        extents = list(self.extents)[:8]
        for i in range(8):
            start, count = extents[i] if i < len(extents) else (0, 0)
            out += struct.pack(">II", start, count)
        return bytes(out)


def _pack_fork(logical_size: int, blocks: int, start: int) -> bytes:
    return Fork(logical_size, 0, blocks, [(start, blocks)] if blocks else []).encode()


def _pack_permissions(mode: int, uid: int = 0, gid: int = 0) -> bytes:
    return struct.pack(">IIBBHI", uid, gid, 0, 0, mode & 0xFFFF, 0)


def _folder_record(folder_id: int, valence: int, mode: int, now: int) -> bytes:
    out = bytearray(struct.pack(">hHIIIIIII", 1, 0, valence, folder_id,
                                now, now, now, now, now))
    out += _pack_permissions(mode)
    out += b"\x00" * 16          # userInfo
    out += b"\x00" * 16          # finderInfo
    out += struct.pack(">II", 0, 0)
    assert len(out) == 88, len(out)
    return bytes(out)


def _file_record(file_id: int, size: int, blocks: int, start: int, mode: int,
                 now: int, flags: int = 0) -> bytes:
    out = bytearray(struct.pack(">hHIIIIIII", 2, flags, 0, file_id,
                                now, now, now, now, now))
    out += _pack_permissions(mode)
    out += b"\x00" * 16          # userInfo
    out += b"\x00" * 16          # finderInfo
    out += struct.pack(">II", 0, 0)
    out += _pack_fork(size, blocks, start)
    out += Fork().encode()       # resource fork 为空
    assert len(out) == 248, len(out)
    return bytes(out)


def _thread_record(rtype: int, parent_id: int, name: str) -> bytes:
    encoded = name.encode("utf-16-be")
    return struct.pack(">hHIH", rtype, 0, parent_id, len(name)) + encoded


def _catalog_key(parent_id: int, name: str) -> bytes:
    encoded = name.encode("utf-16-be")
    key_len = 4 + 2 + len(encoded)
    return struct.pack(">HIH", key_len, parent_id, len(name)) + encoded


def _key_sort_value(key: bytes) -> tuple[int, str, str]:
    parent = _be32(key, 2)
    name_len = _be16(key, 6)
    name = key[8:8 + name_len * 2].decode("utf-16-be", "replace")
    return parent, name.lower(), name


class Volume:
    """一个 HFS+ 卷（以内存中的裸镜像表示）。"""

    def __init__(self, raw: bytes, log=None):
        self.raw = bytearray(raw)
        self.log = log
        if len(self.raw) < VOLUME_HEADER_OFFSET + 512:
            raise HfsError("镜像太小，不是 HFS+ 卷")
        header = bytes(self.raw[VOLUME_HEADER_OFFSET:VOLUME_HEADER_OFFSET + 512])
        self.header = header
        if header[:2] not in (HFS_SIG, HFSX_SIG):
            raise HfsError(f"HFS+ 签名不对: {header[:2]!r}")
        self.attributes = _be32(header, 4)
        self.journal_info_block = _be32(header, 12)
        self.file_count = _be32(header, 32)
        self.folder_count = _be32(header, 36)
        self.block_size = _be32(header, 40)
        self.total_blocks = _be32(header, 44)
        self.free_blocks = _be32(header, 48)
        self.next_allocation = _be32(header, 52)
        self.next_catalog_id = _be32(header, 64)
        self.write_count = _be32(header, 68)
        self.allocation_fork = Fork.parse(header, 112)
        self.extents_fork = Fork.parse(header, 192)
        self.catalog_fork = Fork.parse(header, 272)
        self.attributes_fork = Fork.parse(header, 352)
        self.startup_fork = Fork.parse(header, 432)
        self._bitmap: bytearray | None = None
        self.records: list[dict] = []
        self._index: dict[tuple[int, str], int] = {}
        self._folders: dict[int, int] = {}   # folderID -> records 下标
        self._load_catalog()

    # ------------------------------------------------------------ fork 读取
    def read_fork(self, fork: Fork) -> bytes:
        if fork.logical_size == 0:
            return b""
        if sum(count for _start, count in fork.extents) * self.block_size < fork.logical_size:
            raise HfsError("fork 需要 extents overflow，本实现暂不支持")
        out = bytearray()
        for start, count in fork.extents:
            out += self.raw[start * self.block_size:(start + count) * self.block_size]
        return bytes(out[:fork.logical_size])

    def _write_fork_bytes(self, fork: Fork, data: bytes) -> None:
        """把数据按 fork 的 extents 写回镜像（不足部分补零）。"""
        offset = 0
        for start, count in fork.extents:
            span = count * self.block_size
            chunk = data[offset:offset + span]
            base = start * self.block_size
            self.raw[base:base + len(chunk)] = chunk
            if len(chunk) < span:
                self.raw[base + len(chunk):base + span] = b"\x00" * (span - len(chunk))
            offset += span

    # ------------------------------------------------------------ B 树读取
    def _load_catalog(self) -> None:
        tree = self.read_fork(self.catalog_fork)
        if not tree:
            raise HfsError("catalog fork 为空")
        header_node = tree[:4096]
        # B-tree 头记录紧跟 14 字节的节点描述符（没有 keyLength 前缀）
        # BTHeaderRec 内部偏移：treeDepth0 rootNode2 leafRecords6 firstLeaf10 lastLeaf14
        # nodeSize18 maxKey20 totalNodes22 freeNodes26 clumpSize32 btreeType36 keyCmp37 attr38
        node_size = _be16(header_node, 14 + 18)
        if node_size not in (512, 1024, 2048, 4096, 8192, 16384, 32768):
            # 少见的布局兜底：从前 512 字节里扫
            node_size = 4096
        self.node_size = node_size
        self.first_leaf = _be32(header_node, 14 + 10)
        self.root_node = _be32(header_node, 14 + 2)
        self.tree_depth = _be16(header_node, 14 + 0)
        self.leaf_records = _be32(header_node, 14 + 6)
        self.max_key_length = _be16(header_node, 14 + 20)
        self.btree_type = header_node[14 + 36]
        self.key_compare_type = header_node[14 + 37]
        self.btree_attributes = _be32(header_node, 14 + 38)
        node = self.first_leaf
        seen = set()
        while node and node not in seen:
            seen.add(node)
            start = node * node_size
            raw_node = tree[start:start + node_size]
            if len(raw_node) < node_size:
                raise HfsError("catalog B 树节点越界")
            for key, data in self._node_records(raw_node, node_size):
                name = self._key_name(key)
                parent = _be32(key, 2)
                rtype = struct.unpack_from(">h", data, 0)[0] if len(data) >= 2 else 0
                index = len(self.records)
                self.records.append({"parent": parent, "name": name, "type": rtype, "data": data})
                self._index.setdefault((parent, name), index)
                if rtype == 1 and name:
                    self._folders[struct.unpack_from(">I", data, 8)[0]] = index
            node = _be32(raw_node, 0)  # fLink
        if self.log:
            self.log.trace(f"HFS+ 卷: blockSize={self.block_size} total={self.total_blocks} "
                           f"catalog 节点={len(self.records)} nodeSize={node_size}")

    @staticmethod
    def _key_name(key: bytes) -> str:
        name_len = _be16(key, 6)
        return key[8:8 + name_len * 2].decode("utf-16-be", "replace")

    @staticmethod
    def _node_records(node: bytes, node_size: int) -> list[tuple[bytes, bytes]]:
        if len(node) < 14:
            return []
        num = _be16(node, 10)
        if num == 0:
            return []
        offsets = []
        for i in range(num):
            pos = node_size - 2 * (i + 1)
            if pos < 14:
                return []
            offsets.append(_be16(node, pos))
        free_pos = node_size - 2 * (num + 1)
        free = _be16(node, free_pos) if free_pos >= 14 else node_size
        out = []
        for i, start in enumerate(offsets):
            end = offsets[i + 1] if i + 1 < len(offsets) else free
            if not (14 <= start < end <= node_size):
                continue
            record = node[start:end]
            key_len = _be16(record, 0)
            key_total = 2 + key_len
            if key_total > len(record):
                continue
            out.append((record[:key_total], record[key_total:]))
        return out

    # ------------------------------------------------------------ 位图
    @property
    def bitmap(self) -> bytearray:
        if self._bitmap is None:
            self._bitmap = bytearray(self.read_fork(self.allocation_fork))
            needed = (self.total_blocks + 7) // 8
            if len(self._bitmap) < needed:
                self._bitmap += b"\x00" * (needed - len(self._bitmap))
        return self._bitmap

    def is_used(self, block: int) -> bool:
        return bool(self.bitmap[block // 8] & (0x80 >> (block % 8)))

    def set_used(self, block: int, used: bool) -> None:
        byte = block // 8
        mask = 0x80 >> (block % 8)
        if used:
            self.bitmap[byte] |= mask
        else:
            self.bitmap[byte] &= ~mask & 0xFF

    def find_run(self, count: int, start_hint: int | None = None) -> int | None:
        total = self.total_blocks
        first = start_hint if start_hint is not None else 0
        run_start = None
        run_len = 0
        for block in range(first, total):
            if self.is_used(block):
                run_start = None
                run_len = 0
                continue
            if run_start is None:
                run_start = block
                run_len = 0
            run_len += 1
            if run_len >= count:
                return run_start
        return None

    def alloc(self, count: int) -> int:
        if count <= 0:
            return 0
        start = self.find_run(count)
        if start is None:
            self.grow(count * self.block_size)
            start = self.find_run(count)
        if start is None:
            raise HfsError("没有足够的连续空闲块")
        for block in range(start, start + count):
            self.set_used(block, True)
        self.free_blocks -= count
        self.next_allocation = start + count
        return start

    def free_blocks_range(self, start: int, count: int) -> None:
        for block in range(start, start + count):
            if self.is_used(block):
                self.set_used(block, False)
                self.free_blocks += 1

    # ------------------------------------------------------------ 扩容
    def grow(self, extra_bytes: int) -> None:
        blocks = max(1, math.ceil(extra_bytes / self.block_size))
        old_end = self.total_blocks * self.block_size
        new_total = self.total_blocks + blocks
        target_len = new_total * self.block_size
        if len(self.raw) < target_len:
            self.raw += b"\x00" * (target_len - len(self.raw))
        # 新块标记为空闲
        needed = (new_total + 7) // 8
        if len(self.bitmap) < needed:
            self.bitmap.extend(b"\x00" * (needed - len(self.bitmap)))
        for block in range(self.total_blocks, new_total):
            self.set_used(block, False)
        self.free_blocks += blocks
        self.total_blocks = new_total
        if self.log:
            self.log.trace(f"HFS+ 扩容 {blocks} 块（{extra_bytes} 字节，offset 0x{old_end:X}）")

    # ------------------------------------------------------------ 目录/文件
    def _find(self, parent: int, name: str) -> dict | None:
        index = self._index.get((parent, name))
        return self.records[index] if index is not None else None

    def _add_record(self, parent: int, name: str, rtype: int, data: bytes) -> dict:
        record = {"parent": parent, "name": name, "type": rtype, "data": data}
        self._index[(parent, name)] = len(self.records)
        self.records.append(record)
        return record

    def ensure_dir(self, parts: list[str], mode: int = 0o755) -> int:
        """从根目录开始逐层创建目录，返回最后一级的 folderID。"""
        folder_id = ROOT_FOLDER_ID
        for part in parts:
            if not part:
                continue
            record = self._find(folder_id, part)
            if record is not None and record["type"] == 1:
                folder_id = _be32(record["data"], 8)
                continue
            now = hfs_time()
            new_id = self.next_catalog_id
            self.next_catalog_id += 1
            data = _folder_record(new_id, 0, mode | 0o040000, now)
            record = self._add_record(folder_id, part, 1, data)
            self._folders[new_id] = len(self.records) - 1
            self._add_record(new_id, "", 3, _thread_record(3, folder_id, part))
            self.folder_count += 1
            folder_id = new_id
        return folder_id

    def _bump_valence(self, folder_id: int) -> None:
        record = self._folders.get(folder_id)
        if record is None:
            return
        data = bytearray(self.records[record]["data"])
        valence = _be32(data, 4) + 1
        struct.pack_into(">I", data, 4, valence)
        self.records[record]["data"] = bytes(data)

    def add_file(self, parent: int, name: str, payload: bytes, mode: int,
                 symlink: bool = False) -> None:
        existing = self._find(parent, name)
        if existing is not None and existing["type"] == 2:
            # 覆盖已有文件：释放旧数据块，保留 CNID
            old = existing["data"]
            old_fork = Fork.parse(old, 88)
            for start, count in old_fork.extents:
                self.free_blocks_range(start, count)
            file_id = _be32(old, 8)
            self.records.remove(existing)
            self._index.pop((parent, name), None)
            self._add_record(parent, name, 2, b"")
            record = self._find(parent, name)
            is_new = False
        elif existing is not None and existing["type"] == 1:
            raise HfsError(f"{name} 已存在且是目录，无法写成文件")
        else:
            file_id = self.next_catalog_id
            self.next_catalog_id += 1
            record = self._add_record(parent, name, 2, b"")
            is_new = True

        blocks = math.ceil(len(payload) / self.block_size)
        start = self.alloc(blocks) if blocks else 0
        if blocks:
            offset = start * self.block_size
            self.raw[offset:offset + len(payload)] = payload
        file_mode = (0o120000 if symlink else 0o100000) | (mode & 0o7777)
        record["data"] = _file_record(file_id, len(payload), blocks, start, file_mode, hfs_time())
        if is_new:
            self._add_record(file_id, "", 4, _thread_record(4, parent, name))
            self.file_count += 1
            self._bump_valence(parent)

    # ------------------------------------------------------------ tar 注入
    def inject_tar(self, tar_bytes: bytes, extend_ratio: float = 1.05) -> int:
        import io
        import tarfile

        self.grow(int(len(tar_bytes) * extend_ratio) + self.block_size)
        added = 0
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tar:
            for member in tar.getmembers():
                name = member.name
                while name.startswith("./"):
                    name = name[2:]
                name = name.strip("/")
                if not name or name == ".":
                    continue
                parts = [part for part in name.split("/") if part]
                parent = self.ensure_dir(parts[:-1])
                base = parts[-1]
                if member.isdir():
                    self.ensure_dir(parts, mode=(member.mode or 0o755) & 0o7777)
                    continue
                if member.issym():
                    target = member.linkname.encode("utf-8")
                    self.add_file(parent, base, target, member.mode or 0o777, symlink=True)
                    added += 1
                    continue
                if member.islnk():
                    target_parts = [p for p in member.linkname.strip("/").split("/") if p]
                    source = self._find(self.ensure_dir(target_parts[:-1]), target_parts[-1])
                    if source is None:
                        raise HfsError(f"硬链接目标不存在: {member.linkname}")
                    self.add_file(parent, base, self._file_payload(source), member.mode or 0o644)
                    added += 1
                    continue
                if not member.isfile():
                    continue
                handle = tar.extractfile(member)
                payload = handle.read() if handle else b""
                self.add_file(parent, base, payload, member.mode or 0o644)
                added += 1
        if self.log:
            self.log.success(f"ssh.tar 注入完成：{added} 个文件")
        return added

    def _file_payload(self, record: dict) -> bytes:
        fork = Fork.parse(record["data"], 88)
        out = bytearray()
        for start, count in fork.extents:
            out += self.raw[start * self.block_size:(start + count) * self.block_size]
        return bytes(out[: fork.logical_size])

    # ------------------------------------------------------------ 重建 catalog
    def _build_tree(self) -> bytes:
        node_size = self.node_size
        records = sorted(self.records, key=lambda rec: _key_sort_value(
            _catalog_key(rec["parent"], rec["name"])))
        packed = []
        for rec in records:
            key = _catalog_key(rec["parent"], rec["name"])
            body = key + rec["data"]
            if len(body) & 1:
                body += b"\x00"
            if len(body) + 14 + 4 > node_size:
                raise HfsError(f"记录太大，无法放进 {node_size} 字节的节点: {rec['name']}")
            packed.append(body)

        # 叶子节点（节点号从 1 开始）
        leaves: list[list[bytes]] = []
        current: list[bytes] = []
        used = 0
        for body in packed:
            if current and 14 + used + len(body) + 2 * (len(current) + 2) > node_size:
                leaves.append(current)
                current = []
                used = 0
            if 14 + len(body) + 4 > node_size:
                raise HfsError("单条记录超过了节点大小")
            current.append(body)
            used += len(body)
        if current:
            leaves.append(current)
        if not leaves:
            leaves = [[]]

        nodes: dict[int, bytes] = {}
        node_no = 1
        leaf_numbers = []
        for index, leaf in enumerate(leaves):
            f_link = node_no + 1 if index + 1 < len(leaves) else 0
            b_link = node_no - 1 if index > 0 else 0
            node = self._pack_node(KIND_LEAF, 1, leaf, node_size, f_link, b_link)
            nodes[node_no] = node
            leaf_numbers.append(node_no)
            node_no += 1
        first_leaf, last_leaf = leaf_numbers[0], leaf_numbers[-1]

        # 索引层
        level = []
        for index, leaf in enumerate(leaves):
            if leaf:
                key = leaf[0][: 2 + _be16(leaf[0], 0)]
            else:
                key = _catalog_key(ROOT_FOLDER_ID, "")
            level.append((key, leaf_numbers[index]))
        height = 1
        while len(level) > 1:
            groups: list[list[tuple[bytes, int]]] = []
            current_group: list[tuple[bytes, int]] = []
            used = 0
            for item in level:
                record_len = len(item[0]) + 4
                if record_len & 1:
                    record_len += 1
                if current_group and 14 + used + record_len + 2 * (len(current_group) + 2) > node_size:
                    groups.append(current_group)
                    current_group = []
                    used = 0
                current_group.append(item)
                used += record_len
            if current_group:
                groups.append(current_group)
            new_level = []
            for group in groups:
                child_records = []
                for key, child in group:
                    child_records.append(key + struct.pack(">I", child))
                nodes[node_no] = self._pack_node(KIND_INDEX, height + 1, child_records, node_size, 0, 0)
                new_level.append((group[0][0], node_no))
                node_no += 1
            level = new_level
            height += 1
            if len(level) == 1:
                break
        root = level[0][1]
        depth = height if len(leaves) > 1 else 1
        if len(leaves) == 1:
            root = leaf_numbers[0]
            depth = 1

        total_nodes = node_no
        header_rec = bytearray(106)
        struct.pack_into(">H", header_rec, 0, depth)
        struct.pack_into(">I", header_rec, 2, root)
        struct.pack_into(">I", header_rec, 6, len(packed))
        struct.pack_into(">I", header_rec, 10, first_leaf)
        struct.pack_into(">I", header_rec, 14, last_leaf)
        struct.pack_into(">H", header_rec, 18, node_size)
        struct.pack_into(">H", header_rec, 20, max(512, min(516, node_size // 2)))
        struct.pack_into(">I", header_rec, 22, total_nodes)
        struct.pack_into(">I", header_rec, 26, 0)
        struct.pack_into(">I", header_rec, 32, node_size)
        header_rec[36] = 0
        header_rec[37] = 0xCF
        struct.pack_into(">I", header_rec, 38, 0x00000006)  # big keys + variable index keys
        # B 树头节点里的 map 记录要标记已用节点（MSB 在前，与卷分配位图一致），
        # 并且像原卷一样占满头节点剩余空间（记录偏移到节点末尾的 offsets 数组）。
        # 之前写的是全 0：map 声称所有节点都空闲、freeNodes 却是 0，内核在第一次
        # 改 catalog（rc.boot 里的 rm/mv）时会把头节点当成空闲节点分配并覆盖掉，
        # 结果 ramdisk 挂载后一写就崩、设备回到 NAND iOS。
        map_len = node_size - 2 * 4 - (14 + 106 + 128)
        map_len = max(map_len, math.ceil(total_nodes / 8))
        map_bytes = bytearray(map_len)
        for number in range(total_nodes):
            map_bytes[number // 8] |= 0x80 >> (number % 8)
        header_node = self._pack_node(KIND_HEADER, 0,
                                      [bytes(header_rec),
                                       b"\x00" * 128,
                                       bytes(map_bytes)],
                                      node_size, 0, 0)
        nodes[0] = header_node
        tree = bytearray(total_nodes * node_size)
        for number, node in nodes.items():
            tree[number * node_size:(number + 1) * node_size] = node
        return bytes(tree), total_nodes

    @staticmethod
    def _pack_node(kind: int, height: int, records: list[bytes], node_size: int,
                   f_link: int = 0, b_link: int = 0) -> bytes:
        node = bytearray(node_size)
        struct.pack_into(">II", node, 0, f_link, b_link)
        node[8] = kind & 0xFF
        node[9] = height & 0xFF
        struct.pack_into(">H", node, 10, len(records))
        offset = 14
        offsets = []
        for record in records:
            offsets.append(offset)
            node[offset:offset + len(record)] = record
            offset += len(record)
        free = _align2(offset)
        for index, record_offset in enumerate(offsets):
            struct.pack_into(">H", node, node_size - 2 * (index + 1), record_offset)
        struct.pack_into(">H", node, node_size - 2 * (len(records) + 1), free)
        return bytes(node)

    # ------------------------------------------------------------ 落盘
    def save(self) -> bytes:
        tree, total_nodes = self._build_tree()
        needed_blocks = max(1, math.ceil(len(tree) / self.block_size))
        # 先释放旧 catalog 块，再分配新块
        old_fork = self.catalog_fork
        for start, count in old_fork.extents:
            self.free_blocks_range(start, count)
        catalog_start = self.alloc(needed_blocks)
        offset = catalog_start * self.block_size
        self.raw[offset:offset + len(tree)] = tree
        self.catalog_fork = Fork(len(tree), 0, needed_blocks, [(catalog_start, needed_blocks)])

        # 位图（allocation fork）可能因扩容变长
        need_bitmap_blocks = max(1, math.ceil(len(self.bitmap) / self.block_size))
        current_blocks = sum(count for _s, count in self.allocation_fork.extents)
        if need_bitmap_blocks > current_blocks:
            old_fork = self.allocation_fork
            for start, count in old_fork.extents:
                self.free_blocks_range(start, count)
            start = self.alloc(need_bitmap_blocks)
            self.allocation_fork = Fork(0, 0, need_bitmap_blocks, [(start, need_bitmap_blocks)])
        bitmap = bytes(self.bitmap)
        self.allocation_fork.logical_size = len(bitmap)
        self._write_fork_bytes(self.allocation_fork, bitmap)

        self._write_header()
        return bytes(self.raw)

    def _write_header(self) -> None:
        now = hfs_time()
        self.attributes &= ~(1 << 13)          # 关闭日志
        self.attributes |= (1 << 8)            # unmounted
        self.attributes &= ~(1 << 11)          # 不处于不一致状态
        header = bytearray(512)
        header[0:2] = self.header[:2]
        struct.pack_into(">H", header, 2, 4)
        struct.pack_into(">I", header, 4, self.attributes)
        header[8:12] = b"10.0"
        struct.pack_into(">I", header, 12, 0)
        struct.pack_into(">IIII", header, 16, _be32(self.header, 16), now,
                         _be32(self.header, 24), now)
        struct.pack_into(">II", header, 32, self.file_count, self.folder_count)
        struct.pack_into(">IIII", header, 40, self.block_size, self.total_blocks,
                         self.free_blocks, self.next_allocation)
        struct.pack_into(">II", header, 56, _be32(self.header, 56), _be32(self.header, 60))
        struct.pack_into(">I", header, 64, self.next_catalog_id)
        struct.pack_into(">I", header, 68, self.write_count + 1)
        header[72:80] = self.header[72:80]
        header[80:112] = self.header[80:112]
        header[112:192] = self.allocation_fork.encode()
        header[192:272] = self.extents_fork.encode()
        header[272:352] = self.catalog_fork.encode()
        header[352:432] = self.attributes_fork.encode()
        header[432:512] = self.startup_fork.encode()
        self.raw[VOLUME_HEADER_OFFSET:VOLUME_HEADER_OFFSET + 512] = header
        # 备用卷头：卷尾前 1024 字节
        alt = len(self.raw) - 1024
        if alt > VOLUME_HEADER_OFFSET + 512:
            self.raw[alt:alt + 512] = header
        self.header = bytes(header)

    # ------------------------------------------------------------ 自检
    def selfcheck(self) -> None:
        check = Volume(bytes(self.raw))
        for rec in self.records:
            if not rec["name"]:
                continue
            found = check._find(rec["parent"], rec["name"])
            if found is None:
                raise HfsError(f"自检失败：{rec['name']} 不在重建后的 catalog 里")
            if rec["type"] == 2:
                payload = check._file_payload(found)


def format_volume(block_size: int = 4096, total_blocks: int = 4096,
                  volume_name: str = "ramdisk") -> bytes:
    """生成一个只含根目录的最小 HFS+ 卷（用于测试）。"""
    raw = bytearray(total_blocks * block_size)
    now = hfs_time()
    root_data = _folder_record(ROOT_FOLDER_ID, 0, 0o040755, now)
    root_key = _catalog_key(1, volume_name)
    thread = _thread_record(3, 1, volume_name)
    thread_key = _catalog_key(ROOT_FOLDER_ID, "")

    records = sorted([root_key + root_data, thread_key + thread],
                     key=lambda r: _key_sort_value(r[: 2 + _be16(r, 0)]))
    node_size = 4096
    nodes = {1: Volume._pack_node(KIND_LEAF, 1, records, node_size)}
    header_rec = bytearray(106)
    struct.pack_into(">H", header_rec, 0, 1)   # depth
    struct.pack_into(">I", header_rec, 2, 1)   # root
    struct.pack_into(">I", header_rec, 6, len(records))
    struct.pack_into(">I", header_rec, 10, 1)
    struct.pack_into(">I", header_rec, 14, 1)
    struct.pack_into(">H", header_rec, 18, node_size)
    struct.pack_into(">H", header_rec, 20, 516)
    struct.pack_into(">I", header_rec, 22, 2)  # totalNodes
    struct.pack_into(">I", header_rec, 32, node_size)
    header_rec[37] = 0xCF
    struct.pack_into(">I", header_rec, 38, 0x00000006)
    map_bytes = bytearray(4)
    nodes[0] = Volume._pack_node(KIND_HEADER, 0,
                                 [bytes(header_rec),
                                  b"\x00" * 128,
                                  bytes(map_bytes)], node_size)

    # 分配：块 0 = 卷头 + 位图；块 1..2 = catalog
    tree = bytearray(2 * node_size)
    for number, node in nodes.items():
        tree[number * node_size:(number + 1) * node_size] = node
    catalog_start = 1
    catalog_blocks = math.ceil(len(tree) / block_size)
    raw[catalog_start * block_size:catalog_start * block_size + len(tree)] = tree
    bitmap = bytearray(math.ceil(total_blocks / 8))
    for block in range(0, catalog_start + catalog_blocks):
        bitmap[block // 8] |= 0x80 >> (block % 8)
    bitmap_start = 0

    header = bytearray(512)
    header[0:2] = HFS_SIG
    struct.pack_into(">H", header, 2, 4)
    struct.pack_into(">I", header, 4, (1 << 8))
    header[8:12] = b"10.0"
    struct.pack_into(">IIII", header, 16, now, now, 0, now)
    struct.pack_into(">II", header, 32, 0, 1)
    struct.pack_into(">IIII", header, 40, block_size, total_blocks,
                     total_blocks - (catalog_start + catalog_blocks), 0)
    struct.pack_into(">II", header, 56, block_size, block_size)
    struct.pack_into(">I", header, 64, 16)
    header[112:192] = Fork(len(bitmap), 0, 1, [(bitmap_start, 1)]).encode()
    header[192:272] = Fork().encode()
    header[272:352] = Fork(len(tree), 0, catalog_blocks,
                           [(catalog_start, catalog_blocks)]).encode()
    header[352:432] = Fork().encode()
    header[432:512] = Fork().encode()
    raw[1024:1536] = header
    raw[bitmap_start * block_size:bitmap_start * block_size + len(bitmap)] = bitmap
    alt = len(raw) - 1024
    raw[alt:alt + 512] = header
    return bytes(raw)
