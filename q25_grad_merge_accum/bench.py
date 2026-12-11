"""打印累加偏差与峰值额外内存。"""
from array import array
import time
import tracemalloc

import cases
from _oracle import load
from core import merge_gradient_shards

oracle = load()


def main():
    shards, dim = cases.hidden_case()
    try:
        out = array('d', [0.0]) * dim
        t0 = time.perf_counter()
        used = merge_gradient_shards(shards, out)
        dt = time.perf_counter() - t0
    except NotImplementedError:
        print("stub: merge_gradient_shards 尚未实现")
        return
    base = array('d', [0.0]) * dim
    oracle.merge_gradient_shards(shards, base)
    err = 0.0
    for i in range(dim):
        scale = abs(base[i]) or 1.0
        e = abs(out[i] - base[i]) / scale
        if e > err:
            err = e
    probe = array('d', [0.0]) * dim
    tracemalloc.start()
    merge_gradient_shards(shards, probe)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print("unique_shards: %d" % used)
    print("seconds      : %.4f" % dt)
    print("peak_scratch : %d B" % peak)
    print("rel_error    : %.3e" % err)


main()
