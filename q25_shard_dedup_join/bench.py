"""打印吞吐、加速比与峰值内存。"""
from array import array
import time
import tracemalloc

import cases
from _oracle import load
from core import dedup_join

oracle = load()


def measure(fn, left, right, cap, reps=3):
    s = array('q', [0]) * cap
    k = array('q', [0]) * cap
    p = array('q', [0]) * cap
    best = 1e9
    n = 0
    for _ in range(reps):
        t0 = time.perf_counter()
        n = fn(left, right, s, k, p)
        dt = time.perf_counter() - t0
        if dt < best:
            best = dt
    return best, n


def main():
    spec = cases.BENCH
    left, right = cases.build(spec["seed"], spec["shards"], spec["keys"], spec["dup"], spec["chunk"])
    cap = spec["shards"] * spec["keys"] + 8
    try:
        t_cand, n = measure(dedup_join, left, right, cap)
    except NotImplementedError:
        print("stub: dedup_join 尚未实现")
        return
    t_base, _ = measure(oracle.dedup_join, left, right, cap)
    ps = array('q', [0]) * cap
    pk = array('q', [0]) * cap
    pp = array('q', [0]) * cap
    tracemalloc.start()
    dedup_join(left, right, ps, pk, pp)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print("joined       : %d" % n)
    print("peak_scratch : %d B" % peak)
    print("candidate    : %.0f rec/s" % (n / t_cand))
    print("reference    : %.0f rec/s" % (n / t_base))
    print("speedup      : %.2fx" % (t_base / t_cand))


main()
