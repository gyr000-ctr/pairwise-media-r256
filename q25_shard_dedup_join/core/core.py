"""分片去重连接（待实现）。"""
from __future__ import annotations


def dedup_join(left_chunks, right_chunks, out_shard, out_key, out_payload):
    """对两条按 (分片, 键) 升序的记录流做去重内连接。

    left_chunks  -- 左侧记录流的字节块序列
    right_chunks -- 右侧记录流的字节块序列
    out_shard    -- 预分配的分片号数组
    out_key      -- 预分配的键数组
    out_payload  -- 预分配的载荷数组
    返回写出的组合数；输入非法时拒绝。
    """
    raise NotImplementedError
