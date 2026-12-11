"""行为验收：等价、去重、精度、非法拒绝、内存。"""
from array import array
import tracemalloc

import cases
from _oracle import load
from core import merge_gradient_shards

oracle = load()
MAX_PEAK = 65536
MAX_REL = 1e-9


def compare(shards, dim):
    base = array('d', [0.0]) * dim
    n1 = oracle.merge_gradient_shards(shards, base)
    out = array('d', [0.0]) * dim
    n2 = merge_gradient_shards(shards, out)
    assert n1 == n2, "计入分片数 %d != %d" % (n2, n1)
    worst = 0.0
    for i in range(dim):
        scale = abs(base[i]) or 1.0
        e = abs(out[i] - base[i]) / scale
        if e > worst:
            worst = e
    assert worst <= MAX_REL, "相对偏差 %.3e 超过上限" % worst
    return worst


for spec in cases.public_cases():
    compare(spec["shards"], spec["dim"])

shards, dim = cases.hidden_case()
worst = compare(shards, dim)

probe = array('d', [0.0]) * dim
tracemalloc.start()
merge_gradient_shards(shards, probe)
_, peak = tracemalloc.get_traced_memory()
tracemalloc.stop()
print("peak=%d rel=%.3e worst=%.3e" % (peak, worst, worst))

assert peak <= MAX_PEAK, "峰值额外内存 %d B 超过上限 %d B" % (peak, MAX_PEAK)

for bad in cases.illegal_cases(16):
    try:
        merge_gradient_shards(bad, array('d', [0.0]) * 16)
    except Exception:
        pass
    else:
        raise AssertionError("非法输入未被拒绝")

small = cases.build(24, 8, 6, 2)
compare(small, 8)
print("OK peak=%d rel=%.3e" % (peak, worst))
