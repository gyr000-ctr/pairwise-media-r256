"""分桶统计（待实现）。"""
from __future__ import annotations


def bucket_histogram(chunks, edges, out_counts):
    """统计 4 字节小端无符号样本落入各桶的个数。

    chunks     -- 字节块序列，块边界可在任意字节处
    edges      -- 桶边界，严格升序，长度为桶数加一
    out_counts -- 预分配的计数数组，长度即桶数
    返回 (样本总数, 越界样本数)；输入非法时拒绝。
    """
    raise NotImplementedError
