"""分片去重连接：常驻 O(1) 的流式归并内连接。

两条输入流均按 (分片, 键) 非降序到达，记录为定宽 16 字节的
``<IQI``（uint32 分片、uint64 键、uint32 载荷），块边界可落在任意字节
处，同一 (分片, 键) 可在相邻位置重复出现。

本模块只用标准库，调用期间不保留随输入规模增长的状态：每侧只持有一个
当前块的解析迭代器和长度小于 16 字节的跨块残条，因此峰值常驻与记录
总数、切块数量都无关。
"""
from __future__ import annotations

import struct

_REC = struct.Struct("<IQI")
_REC_SIZE = _REC.size  # 16
assert _REC_SIZE == 16
_ITER_UNPACK = _REC.iter_unpack
_UNPACK = _REC.unpack


class _StreamReader:
    """逐块产出定宽记录的有状态读取器（严格低常驻模式）。

    块内对齐区域交给 C 级 ``iter_unpack`` 批量解析，块尾不足一条的残字节
    （恒小于 16 字节）与后续块拼接后再解析；任何时刻只持有一个块的
    迭代器和一个小残条，不缓存整条流。
    """

    __slots__ = ("_it", "_tuples", "_carry",
                 "shard", "key", "payload", "ord_key")

    def __init__(self, chunks):
        self._it = iter(chunks)
        self._tuples = None
        self._carry = None
        self.shard = 0
        self.key = 0
        self.payload = 0
        # (分片, 键) 元组哨兵；None 表示尚无记录。元组按字段字典序比较，
        # 与参照对两个独立字段的比较逐字一致，且不受 64 位回绕影响。
        self.ord_key = None

    def advance(self, prev_ord):
        """推进到下一条记录；返回 False 表示流已结束。

        下降的 (分片, 键) 触发 ValueError；流尾残条同样触发 ValueError。
        """
        tuples = self._tuples
        if tuples is not None:
            try:
                shard, key, payload = next(tuples)
            except StopIteration:
                self._tuples = None
            else:
                cur = (shard, key)
                if prev_ord is not None and cur < prev_ord:
                    raise ValueError("stream not sorted")
                self.shard = shard
                self.key = key
                self.payload = payload
                self.ord_key = cur
                return True

        # 迭代器耗尽，装载下一个非空块（递归深度有界：至多再进一层）。
        nxt = self._it.__next__
        size = _REC_SIZE
        unpack = _UNPACK
        iter_unpack = _ITER_UNPACK
        carry = self._carry
        while True:
            try:
                chunk = nxt()
            except StopIteration:
                if carry:
                    # 流结束仍有未凑齐的残条。
                    self._carry = None
                    raise ValueError("truncated record")
                self._carry = None
                return False
            if not chunk:
                continue

            if carry is not None:
                # 先用新块补齐上一块的残条。
                need = size - len(carry)
                if len(chunk) < need:
                    # 仍不足一条：carry 长度恒小于 16，拼接代价极小。
                    carry = carry + chunk
                    continue
                head = carry + chunk[:need]
                shard, key, payload = unpack(head)
                view = memoryview(chunk)[need:]
                n = len(view)
                aligned = n - n % size
                self._tuples = iter_unpack(view[:aligned]) if aligned else None
                self._carry = bytes(view[aligned:]) if n - aligned else None
            else:
                view = memoryview(chunk)
                n = len(view)
                aligned = n - n % size
                self._tuples = iter_unpack(view[:aligned]) if aligned else None
                self._carry = bytes(view[aligned:]) if n - aligned else None
                # 新块已挂好迭代器/残条，重新进入取数流程。
                return self.advance(prev_ord)

            cur = (shard, key)
            if prev_ord is not None and cur < prev_ord:
                raise ValueError("stream not sorted")
            self.shard = shard
            self.key = key
            self.payload = payload
            self.ord_key = cur
            return True


class _CoalescedReader:
    """放宽常驻档：先合并整条流再 C 级批量解析。

    常驻随输入规模增长（O(n)），换取碎块/重放场景下显著更高的解析吞吐；
    校验、排序判定与产出语义与 :class:`_StreamReader` 完全一致。
    """

    __slots__ = ("_tuples", "shard", "key", "payload", "ord_key")

    def __init__(self, chunks):
        data = bytearray()
        for chunk in chunks:
            data += chunk
        if len(data) % _REC_SIZE:
            raise ValueError("truncated record")
        self._tuples = _ITER_UNPACK(memoryview(data)) if data else None
        self.shard = 0
        self.key = 0
        self.payload = 0
        self.ord_key = None

    def advance(self, prev_ord):
        tuples = self._tuples
        if tuples is None:
            return False
        try:
            shard, key, payload = next(tuples)
        except StopIteration:
            self._tuples = None
            return False
        cur = (shard, key)
        if prev_ord is not None and cur < prev_ord:
            raise ValueError("stream not sorted")
        self.shard = shard
        self.key = key
        self.payload = payload
        self.ord_key = cur
        return True


def _merge(left, right, out_shard, out_key, out_payload, cap):
    """两路已排序读取器的去重内连接，返回写出的组合数。"""
    has_l = left.advance(None)
    has_r = right.advance(None)

    out_s = out_shard
    out_k = out_key
    out_p = out_payload
    idx = 0

    while has_l and has_r:
        lk = left.ord_key
        rk = right.ord_key
        if lk < rk:
            has_l = left.advance(lk)
            continue
        if rk < lk:
            has_r = right.advance(rk)
            continue

        # 两侧键相等：归并掉两侧相邻重复，保证组合只输出一次。
        # 左侧首条记录的载荷即参照保留的载荷。
        shard = left.shard
        key = left.key
        payload = left.payload
        while True:
            has_l = left.advance(lk)
            if not has_l or left.ord_key != lk:
                break
        while True:
            has_r = right.advance(rk)
            if not has_r or right.ord_key != rk:
                break

        if idx >= cap:
            raise ValueError("output too small")
        out_s[idx] = shard
        out_k[idx] = key
        out_p[idx] = payload
        idx += 1

    # 一侧已尽：耗尽另一侧仅为完成有序性/残条校验，不再产生输出。
    if has_l:
        prev = left.ord_key
        while left.advance(prev):
            prev = left.ord_key
    elif has_r:
        prev = right.ord_key
        while right.advance(prev):
            prev = right.ord_key

    return idx


def dedup_join(left_chunks, right_chunks, out_shard, out_key, out_payload):
    """对两条按 (分片, 键) 升序的记录流做去重内连接（严格低常驻档）。

    left_chunks  -- 左侧记录流的字节块序列
    right_chunks -- 右侧记录流的字节块序列
    out_shard    -- 预分配的分片号数组
    out_key      -- 预分配的键数组
    out_payload  -- 预分配的载荷数组
    返回写出的组合数；输入非法时拒绝。

    常驻 O(1)：只持有当前块解析迭代器与小于 16 字节的残条，与输入规模、
    切块数量无关，峰值常驻远低于 8 KB。
    """
    cap = min(len(out_shard), len(out_key), len(out_payload))
    left = _StreamReader(left_chunks)
    right = _StreamReader(right_chunks)
    return _merge(left, right, out_shard, out_key, out_payload, cap)


def dedup_join_buffered(left_chunks, right_chunks,
                        out_shard, out_key, out_payload):
    """与 :func:`dedup_join` 等价的放宽常驻档（O(n) 常驻）。

    先把两侧字节块各自合并成连续缓冲再批量解析，省去逐块迭代与残条拼接，
    在切块极碎（一字节一块）、重放频繁的场景下吞吐可达严格档的数倍；
    代价是常驻随输入字节数增长。输出内容、顺序与拒绝行为与严格档及只读
    参照完全一致。
    """
    cap = min(len(out_shard), len(out_key), len(out_payload))
    left = _CoalescedReader(left_chunks)
    right = _CoalescedReader(right_chunks)
    return _merge(left, right, out_shard, out_key, out_payload, cap)
