"""变长前缀流解码（待实现）。"""
from __future__ import annotations


def decode_varint_stream(chunks, out_keys, out_vals):
    """把变长整数对组成的记录流解码进调用方预分配的两个数组。

    chunks   -- 字节块序列，块边界可在任意字节处
    out_keys -- 预分配的 int64 数组，长度即容量
    out_vals -- 同上
    返回成功解码出的记录条数；输入非法时拒绝。
    """
    raise NotImplementedError
