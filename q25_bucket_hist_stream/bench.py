"""打印吞吐、加速比与峰值内存。"""
from array import array
import time
import tracemalloc

import cases
from _oracle import load
from core import bucket_histogram

oracle = load()


def measure(fn, chunks, edges, b, reps=3):
    counts = array('q', [0]) * b
    best = 1e9
    for _ in range(reps):
        t0 = time.perf_counter()
        total, outside = fn(chunks, edges, counts)
        dt = time.perf_counter() - t0
        if dt < best:
            best = dt
    return best, total, outside


def main():
    spec = cases.BENCH
    chunks, edges, b = cases.build(spec["seed"], spec["samples"], spec["buckets"], spec["chunk"])
    try:
        t_cand, total, outside = measure(bucket_histogram, chunks, edges, b)
    except NotImplementedError:
        print("stub: bucket_histogram 尚未实现")
        return
    t_base, _, _ = measure(oracle.bucket_histogram, chunks, edges, b)
    probe = array('q', [0]) * b
    tracemalloc.start()
    bucket_histogram(chunks, edges, probe)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print("samples      : %d" % total)
    print("outside      : %d" % outside)
    print("peak_scratch : %d B" % peak)
    print("candidate    : %.0f sample/s" % (total / t_cand))
    print("reference    : %.0f sample/s" % (total / t_base))
    print("speedup      : %.2fx" % (t_base / t_cand))


main()
