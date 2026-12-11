"""行为验收：等价、去重、非法拒绝、内存与吞吐。"""
from array import array
import time
import tracemalloc

import cases
from _oracle import load
from core import dedup_join

oracle = load()
MAX_PEAK = 8192
MIN_RATE = 400000.0


def run(fn, left, right, cap):
    s = array('q', [0]) * cap
    k = array('q', [0]) * cap
    p = array('q', [0]) * cap
    n = fn(left, right, s, k, p)
    return n, s, k, p


def same(left, right, cap):
    n1, s1, k1, p1 = run(oracle.dedup_join, left, right, cap)
    n2, s2, k2, p2 = run(dedup_join, left, right, cap)
    assert n1 == n2, "组合数 %d != %d" % (n2, n1)
    assert s1[:n1] == s2[:n2], "分片序列与参照不一致"
    assert k1[:n1] == k2[:n2], "键序列与参照不一致"
    assert p1[:n1] == p2[:n2], "载荷序列与参照不一致"


def timed(fn, left, right, cap, reps=3):
    s = array('q', [0]) * cap
    k = array('q', [0]) * cap
    p = array('q', [0]) * cap
    best = 1e9
    for _ in range(reps):
        t0 = time.perf_counter()
        fn(left, right, s, k, p)
        dt = time.perf_counter() - t0
        if dt < best:
            best = dt
    return best


for spec in cases.public_cases():
    same(spec["left"], spec["right"], 512)

left, right = cases.hidden_case()
cap = cases.HIDDEN["shards"] * cases.HIDDEN["keys"] + 8
same(left, right, cap)

records = (sum(len(c) for c in left) + sum(len(c) for c in right)) // 16
t_cand = timed(dedup_join, left, right, cap)
rate = records / t_cand

ps = array('q', [0]) * cap
pk = array('q', [0]) * cap
pp = array('q', [0]) * cap
tracemalloc.start()
dedup_join(left, right, ps, pk, pp)
_, peak = tracemalloc.get_traced_memory()
tracemalloc.stop()
print("peak=%d rate=%.0f records=%d" % (peak, rate, records))

assert peak <= MAX_PEAK, "峰值常驻内存 %d B 超过上限 %d B" % (peak, MAX_PEAK)
assert rate >= MIN_RATE, "吞吐仅 %.0f 条/秒" % rate

for bad in cases.illegal_cases():
    try:
        dedup_join(bad["left"], bad["right"], array('q', [0]) * 16, array('q', [0]) * 16,
                   array('q', [0]) * 16)
    except Exception:
        pass
    else:
        raise AssertionError("非法输入未被拒绝")

small_l, small_r = cases.build(43, 3, 30, 1, 17)
n3, _, _, _ = run(dedup_join, small_l, small_r, 256)
assert n3 > 0, "拒绝之后入口不可用"
print("OK peak=%d rate=%.0f" % (peak, rate))
