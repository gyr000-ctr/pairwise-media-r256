"""行为验收：等价、非法拒绝、内存与吞吐。"""
from array import array
import time
import tracemalloc

import cases
from _oracle import load
from core import decode_varint_stream

oracle = load()
MAX_PEAK = 16384
MIN_SPEEDUP = 3.0


def run(fn, chunks, cap):
    outk = array('q', [0]) * cap
    outv = array('q', [0]) * cap
    n = fn(chunks, outk, outv)
    return n, outk, outv


def same(chunks, cap):
    n1, k1, v1 = run(oracle.decode_varint_stream, chunks, cap)
    n2, k2, v2 = run(decode_varint_stream, chunks, cap)
    assert n1 == n2, "记录条数 %d != %d" % (n2, n1)
    assert k1[:n1] == k2[:n2], "键序列与参照不一致"
    assert v1[:n1] == v2[:n2], "值序列与参照不一致"


def timed(fn, chunks, cap, reps=3):
    outk = array('q', [0]) * cap
    outv = array('q', [0]) * cap
    best = 1e9
    for _ in range(reps):
        t0 = time.perf_counter()
        fn(chunks, outk, outv)
        dt = time.perf_counter() - t0
        if dt < best:
            best = dt
    return best


for spec in cases.public_cases():
    same(spec["chunks"], spec["cap"])

chunks, count = cases.hidden_case()
cap = count + 4
same(chunks, cap)

t_base = timed(oracle.decode_varint_stream, chunks, cap)
t_cand = timed(decode_varint_stream, chunks, cap)

outk = array('q', [0]) * cap
outv = array('q', [0]) * cap
tracemalloc.start()
decode_varint_stream(chunks, outk, outv)
_, peak = tracemalloc.get_traced_memory()
tracemalloc.stop()
print("peak=%d speedup=%.2f" % (peak, t_base / t_cand))

assert peak <= MAX_PEAK, "峰值常驻内存 %d B 超过上限 %d B" % (peak, MAX_PEAK)
assert t_base / t_cand >= MIN_SPEEDUP, "吞吐仅参照的 %.2f 倍" % (t_base / t_cand)

for bad in cases.illegal_samples():
    try:
        decode_varint_stream([bad], array('q', [0]) * 8, array('q', [0]) * 8)
    except Exception:
        pass
    else:
        raise AssertionError("非法输入未被拒绝")

small, small_n = cases.build(5, 40, 13, 0.5)
n3, k3, v3 = run(decode_varint_stream, small, small_n + 4)
assert n3 == small_n, "拒绝之后入口不可用"
print("OK peak=%d speedup=%.2f" % (peak, t_base / t_cand))
