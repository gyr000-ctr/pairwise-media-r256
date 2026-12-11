"""分片梯度归并累加（待实现）。"""
from __future__ import annotations


def merge_gradient_shards(shards, out_sum):
    """把各分片的 float32 载荷累加进 out_sum。

    shards  -- [(shard_id, payload_bytes)]，顺序任意，可能含重复分片
    out_sum -- 预分配的 float64 数组，长度即分量数
    返回实际计入的分片数；输入非法时拒绝。
    """
    raise NotImplementedError
