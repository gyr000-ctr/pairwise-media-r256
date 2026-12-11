"""行为验收：等价、越界计数、非法拒绝、内存与吞吐。"""
from array import array
import time
import tracemalloc

import cases
from _oracle import load
from core import bucket_histogram

oracle = load()
MAX_PEAK = 4096
MIN_SPEEDUP = 5.0


def run(fn, chunks, edges, b):
    counts = array('q', [0]) * b
    total, outside = fn(chunks, edges, counts)
    return total, outside, counts


def same(chunks, edges, b):
    t1, o1, c1 = run(oracle.bucket_histogram, chunks, edges, b)
    t2, o2, c2 = run(bucket_histogram, chunks, edges, b)
    assert (t1, o1) == (t2, o2), "样本数/越界数 %s != %s" % ((t2, o2), (t1, o1))
    assert c1 == c2, "逐桶计数与参照不一致"


def timed(fn, chunks, edges, b, reps=3):
    counts = array('q', [0]) * b
    best = 1e9
    for _ in range(reps):
        t0 = time.perf_counter()
        fn(chunks, edges, counts)
        dt = time.perf_counter() - t0
        if dt < best:
            best = dt
    return best


for spec in cases.public_cases():
    same(spec["chunks"], spec["edges"], spec["buckets"])

chunks, edges, b = cases.hidden_case()
same(chunks, edges, b)

t_base = timed(oracle.bucket_histogram, chunks, edges, b)
t_cand = timed(bucket_histogram, chunks, edges, b)

probe = array('q', [0]) * b
tracemalloc.start()
bucket_histogram(chunks, edges, probe)
_, peak = tracemalloc.get_traced_memory()
tracemalloc.stop()
print("peak=%d speedup=%.2f" % (peak, t_base / t_cand))

assert peak <= MAX_PEAK, "峰值常驻内存 %d B 超过上限 %d B" % (peak, MAX_PEAK)
assert t_base / t_cand >= MIN_SPEEDUP, "吞吐仅参照的 %.2f 倍" % (t_base / t_cand)

for bad in cases.illegal_cases():
    try:
        bucket_histogram(bad["chunks"], bad["edges"], array('q', [0]) * len(bad["out"]))
    except Exception:
        pass
    else:
        raise AssertionError("非法输入未被拒绝")

total, outside, _ = run(bucket_histogram, chunks, edges, b)
assert total == cases.HIDDEN["samples"], "拒绝之后入口不可用"
print("OK peak=%d speedup=%.2f" % (peak, t_base / t_cand))
