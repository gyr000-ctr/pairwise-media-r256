"""分桶统计（流式实现）。"""
from __future__ import annotations

import struct
import sys
from array import array
from bisect import bisect_right

__all__ = ["bucket_histogram"]

if array("I").itemsize == 4:

    def _u32s(buf):
        """把一段 4 字节小端无符号样本解码为可迭代整数（缓冲视图，不复制输入）。"""
        a = array("I")
        a.frombytes(buf)
        if sys.byteorder != "little":
            a.byteswap()
        return a

else:  # 无 4 字节原生无符号类型的平台，退回 struct

    def _u32s(buf):
        return [x[0] for x in struct.iter_unpack("<I", buf)]


def bucket_histogram(chunks, edges, out_counts):
    """统计 4 字节小端无符号样本落入各桶的个数。

    chunks     -- 字节块序列，块边界可在任意字节处
    edges      -- 桶边界，严格升序，长度为桶数加一
    out_counts -- 预分配的计数数组，长度即桶数
    返回 (样本总数, 越界样本数)；输入非法时拒绝。
    """
    b = len(out_counts)
    if b < 1 or len(edges) != b + 1:
        raise ValueError("bad edges")
    prev = -1
    for e in edges:
        if e <= prev:
            raise ValueError("edges not ascending")
        prev = e

    lo = edges[0]
    top = edges[b]
    last = b - 1
    counts = [0] * b
    total = 0
    outside = 0
    pend = b""  # 跨块的残余字节，最多 3 字节
    bl = bisect_right

    for chunk in chunks:
        mv = memoryview(chunk)
        off = 0
        if pend:
            need = 4 - len(pend)
            if len(mv) < need:
                pend += bytes(mv)
                continue
            x = int.from_bytes(pend + bytes(mv[:need]), "little")
            pend = b""
            off = need
            total += 1
            if lo <= x < top:
                counts[bl(edges, x) - 1] += 1
            elif x == top:
                counts[last] += 1
            else:
                outside += 1
        n = (len(mv) - off) // 4
        if n:
            total += n
            for x in _u32s(mv[off:off + n * 4]):
                if lo <= x < top:
                    counts[bl(edges, x) - 1] += 1
                elif x == top:
                    counts[last] += 1
                else:
                    outside += 1
        pend = bytes(mv[off + n * 4:])

    if pend:
        raise ValueError("truncated sample")
    for i in range(b):
        c = counts[i]
        if c:
            out_counts[i] += c
    return total, outside
