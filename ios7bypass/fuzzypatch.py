"""fuzzy_patcher 的 Python 移植。

对应 jar 里的 ``Jsyringe.fuzzy_patch(in, out, patchJson, 80)`` 以及
msftguy/ssh-rd 的 ``fuzzy_patcher/patcher.cpp``：

  * 每个补丁有 patternBytes / patchBytes / patchOffset
  * 相似度 = 逐字节 (pattern XOR image) 的加权评分，权重按离补丁点距离衰减
  * 精确匹配（评分 1.0）且唯一 → 应用；多个精确匹配 → 跳过
  * 无精确匹配时，评分 > fuzz_level（默认 80）→ 应用
"""

from __future__ import annotations

import json
import math
from pathlib import Path

from .util import hex_to_bytes

_DIFF_RATING = [0] * 256
for _i in range(256):
    _count = bin(_i).count("1")
    _rating = 8 - _count
    if _count == 0:
        _rating += 8
    elif (_i & 0x0F) == 0 or (_i & 0xF0) == 0:
        _rating += 4
    _DIFF_RATING[_i] = _rating


class PatchSpec:
    __slots__ = ("pattern", "patch", "offset", "comment")

    def __init__(self, pattern: bytes, patch: bytes, offset: int, comment: str = ""):
        self.pattern = pattern
        self.patch = patch
        self.offset = offset
        self.comment = comment

    def __repr__(self) -> str:  # pragma: no cover
        return f"PatchSpec({self.comment!r}, pattern={len(self.pattern)}B, offset={self.offset})"


def load_patch_file(path: str | Path) -> list[PatchSpec]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    specs = []
    for entry in data.get("patches", []):
        specs.append(
            PatchSpec(
                hex_to_bytes(entry["patternBytes"]),
                hex_to_bytes(entry["patchBytes"]),
                int(entry.get("patchOffset", 0)),
                entry.get("comment", ""),
            )
        )
    return specs


def _weights(size: int, patch_start: int, patch_size: int) -> list[float]:
    weights = [0.0] * size
    for i in range(size):
        if i < patch_start:
            weights[i] = 1.0 / math.sqrt(1.0 + patch_start - i)
        elif i < patch_start + patch_size:
            weights[i] = 1.0
        else:
            weights[i] = 1.0 / math.sqrt(2.0 + i - (patch_start + patch_size))
    return weights


def _correlate(data: bytes, pos: int, pattern: bytes, weights: list[float]) -> float:
    total = 0.0
    for i in range(len(pattern)):
        total += weights[i] * _DIFF_RATING[data[pos + i] ^ pattern[i]]
    return total


def _top_matches(data: bytes, pattern: bytes, weights: list[float], top: int) -> list[tuple[float, int]]:
    """返回评分最高的 top 个 (raw_score, pos)；用 numpy 时走向量化路径。"""
    n = len(data) - len(pattern) + 1
    if n <= 0:
        return []
    try:  # 可选加速：numpy 版本（毫秒级）
        import numpy as np

        arr = np.frombuffer(data, dtype=np.uint8)
        rating = np.array(_DIFF_RATING, dtype=np.float64)
        win = np.lib.stride_tricks.sliding_window_view(arr, len(pattern))
        scores = np.zeros(n, dtype=np.float64)
        w = np.array(weights, dtype=np.float64)
        chunk = 4_000_000
        for start in range(0, n, chunk):
            stop = min(n, start + chunk)
            x = win[start:stop] ^ np.frombuffer(pattern, dtype=np.uint8)
            scores[start:stop] = (rating[x] * w).sum(axis=1)
        if top >= n:
            idx = np.argsort(-scores)[:n]
        else:
            part = np.argpartition(-scores, top - 1)[:top]
            idx = part[np.argsort(-scores[part])]
        return [(float(scores[i]), int(i)) for i in idx]
    except ImportError:
        pass

    best: list[tuple[float, int]] = []
    for pos in range(n):
        score = _correlate(data, pos, pattern, weights)
        if len(best) < top:
            best.append((score, pos))
            best.sort(key=lambda item: item[0], reverse=True)
        elif score > best[-1][0]:
            best[-1] = (score, pos)
            best.sort(key=lambda item: item[0], reverse=True)
    return best


def _normalized_top(data: bytes, spec: PatchSpec, top: int = 2) -> list[tuple[float, int]]:
    weights = _weights(len(spec.pattern), spec.offset, len(spec.patch))
    raw = _top_matches(data, spec.pattern, weights, top)
    calibration = 1.0 / _correlate(spec.pattern, 0, spec.pattern, weights)
    return [(score * calibration, pos) for score, pos in raw]


def _exact_positions(data: bytes, pattern: bytes, limit: int = 3) -> list[int]:
    """找出 pattern 的所有精确出现位置（bytes.find 很快）。"""
    positions = []
    start = 0
    while len(positions) < limit:
        index = data.find(pattern, start)
        if index == -1:
            break
        positions.append(index)
        start = index + 1
    return positions


def apply_patches(data: bytes, specs: list[PatchSpec], fuzz_level: int = 80, log=None) -> tuple[bytes, list[dict]]:
    """返回（打补丁后的数据, 每个补丁的结果列表）。"""
    out = bytearray(data)
    results = []
    for index, spec in enumerate(specs, 1):
        info = {"index": index, "comment": spec.comment, "applied": False, "position": None, "score": None}
        if spec.offset + len(spec.patch) > len(spec.pattern):
            raise ValueError(f"补丁 {index} 的 patchOffset 越界")
        # 快路径：只有一处精确匹配就直接打（同 build 的固件都会命中这里）
        exact = _exact_positions(bytes(out), spec.pattern)
        if len(exact) == 1:
            target = exact[0] + spec.offset
            out[target:target + len(spec.patch)] = spec.patch
            info.update(applied=True, position=target, score=1.0)
            if log:
                log.trace(f"补丁 {index} 精确匹配 @ 0x{target:X}: {spec.comment}")
            results.append(info)
            continue
        if len(exact) >= 2:
            if log:
                log.warn(f"补丁 {index} 有多处精确匹配，跳过: {spec.comment}")
            results.append(info)
            continue
        matches = _normalized_top(bytes(out), spec, top=2)
        if not matches:
            results.append(info)
            if log:
                log.warn(f"补丁 {index} 未找到任何匹配: {spec.comment}")
            continue
        best_score, best_pos = matches[0]
        second = matches[1][0] if len(matches) > 1 else 0.0
        target = best_pos + spec.offset
        exact = 0.9999
        if best_score >= exact and second < exact:
            out[target:target + len(spec.patch)] = spec.patch
            info.update(applied=True, position=target, score=best_score)
            if log:
                log.trace(f"补丁 {index} 精确匹配 @ 0x{target:X}: {spec.comment}")
        elif best_score >= exact and second >= exact:
            if log:
                log.warn(f"补丁 {index} 有多处精确匹配，跳过: {spec.comment}")
        elif 100.0 * best_score > fuzz_level:
            out[target:target + len(spec.patch)] = spec.patch
            info.update(applied=True, position=target, score=best_score)
            if log:
                log.trace(f"补丁 {index} 模糊匹配 {best_score:.4f} @ 0x{target:X}: {spec.comment}")
        else:
            if log:
                log.warn(f"补丁 {index} 相似度不足 {best_score:.4f}: {spec.comment}")
        results.append(info)
    return bytes(out), results


def patch_file(src: str | Path, dst: str | Path, patch_json: str | Path,
               fuzz_level: int = 80, log=None) -> tuple[bool, list[dict]]:
    specs = load_patch_file(patch_json)
    data = Path(src).read_bytes()
    patched, results = apply_patches(data, specs, fuzz_level, log=log)
    Path(dst).write_bytes(patched)
    applied = sum(1 for item in results if item["applied"])
    if log:
        log.info(f"补丁 {applied}/{len(results)} 已应用")
    return applied == len(results), results
