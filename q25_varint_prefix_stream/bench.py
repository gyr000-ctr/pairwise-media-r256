"""打印吞吐、加速比与峰值内存。"""
from array import array
import time
import tracemalloc

import cases
from _oracle import load
from core import decode_varint_stream

oracle = load()


def measure(fn, chunks, cap, reps=3):
    outk = array('q', [0]) * cap
    outv = array('q', [0]) * cap
    best = 1e9
    for _ in range(reps):
        t0 = time.perf_counter()
        n = fn(chunks, outk, outv)
        dt = time.perf_counter() - t0
        if dt < best:
            best = dt
    return best, n


def main():
    spec = cases.BENCH
    chunks, count = cases.build(spec["seed"], spec["count"], spec["chunk"], spec["small"])
    cap = count + 4
    try:
        t_cand, n = measure(decode_varint_stream, chunks, cap)
    except NotImplementedError:
        print("stub: decode_varint_stream 尚未实现")
        return
    t_base, _ = measure(oracle.decode_varint_stream, chunks, cap)
    outk = array('q', [0]) * cap
    outv = array('q', [0]) * cap
    tracemalloc.start()
    decode_varint_stream(chunks, outk, outv)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print("records      : %d" % n)
    print("peak_scratch : %d B" % peak)
    print("candidate    : %.0f rec/s" % (n / t_cand))
    print("reference    : %.0f rec/s" % (n / t_base))
    print("speedup      : %.2fx" % (t_base / t_cand))


main()
