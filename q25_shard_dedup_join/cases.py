"""分片连接语料：种子生成，两侧升序且含相邻重复。"""
import random
import struct

BENCH = dict(seed=6619, shards=16, keys=2500, dup=2, chunk=700)
PUBLIC = [
    dict(seed=41, shards=3, keys=40, dup=1, chunk=13),
    dict(seed=42, shards=5, keys=200, dup=2, chunk=61),
]
HIDDEN = dict(seed=9441, shards=12, keys=1200, dup=2, chunk=333)


def _rec(s, k, p):
    return struct.pack("<IQI", s, k, p)


def build(seed, shards, keys, dup, chunk):
    rnd = random.Random(seed)
    left = []
    right = []
    span = max(keys * 3, 8)
    for s in range(shards):
        pool = sorted(rnd.sample(range(span), keys))
        for k in pool:
            if rnd.random() < 0.62:
                p = rnd.randrange(0, 1 << 32)
                for t in range(dup):
                    left.append(_rec(s, k, p + t))
            if rnd.random() < 0.62:
                for _ in range(dup):
                    right.append(_rec(s, k, 0))
    lb = b"".join(left)
    rb = b"".join(right)
    return _split(lb, seed, chunk), _split(rb, seed ^ 0x99, chunk)


def _split(data, seed, size):
    rnd = random.Random(seed ^ 0x7A7A)
    chunks = []
    i = 0
    ln = len(data)
    while i < ln:
        step = rnd.randrange(1, size + 1)
        chunks.append(data[i:i + step])
        i += step
    return chunks


def public_cases():
    out = []
    for spec in PUBLIC:
        l, r = build(spec["seed"], spec["shards"], spec["keys"], spec["dup"], spec["chunk"])
        out.append(dict(left=l, right=r))
    return out


def hidden_case():
    spec = HIDDEN
    return build(spec["seed"], spec["shards"], spec["keys"], spec["dup"], spec["chunk"])


def illegal_cases():
    good = _rec(0, 5, 7) + _rec(0, 9, 8)
    return [
        dict(left=[good[:-3]], right=[good]),
        dict(left=[good], right=[_rec(0, 9, 1) + _rec(0, 5, 1)]),
        dict(left=[_rec(1, 1, 1) + _rec(0, 1, 1)], right=[good]),
        dict(left=[good], right=[_rec(0, 5, 1) + _rec(0, 5, 1) + b"\x00"]),
    ]
