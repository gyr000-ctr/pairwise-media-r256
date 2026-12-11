"""分桶语料：种子生成，桶边界与样本宽度都由参数决定。"""
import random
import struct

BENCH = dict(seed=8813, samples=200000, buckets=64, chunk=512)
PUBLIC = [
    dict(seed=31, samples=200, buckets=4, chunk=5),
    dict(seed=32, samples=2000, buckets=9, chunk=37),
    dict(seed=33, samples=5000, buckets=1, chunk=256),
]
HIDDEN = dict(seed=9433, samples=120000, buckets=64, chunk=311)


def make_edges(seed, buckets):
    rnd = random.Random(seed ^ 0xBEEF)
    span = 1 << 20
    cuts = sorted(rnd.sample(range(1, span - 1), buckets - 1)) if buckets > 1 else []
    edges = [0]
    for c in cuts:
        edges.append(c)
    edges.append(span)
    return edges


def make_samples(seed, samples, edges):
    rnd = random.Random(seed)
    lo = edges[0]
    hi = edges[-1]
    vals = []
    for _ in range(samples):
        r = rnd.random()
        if r < 0.04:
            vals.append(rnd.randrange(0, 1 << 32))
        elif r < 0.08:
            vals.append(rnd.choice(edges))
        elif r < 0.09:
            vals.append(min(1 << 32, hi + 1) if hi + 1 < (1 << 32) else hi)
        else:
            vals.append(rnd.randrange(lo, hi + 1))
    return vals


def split(data, seed, size):
    rnd = random.Random(seed ^ 0x1234)
    chunks = []
    i = 0
    ln = len(data)
    while i < ln:
        step = rnd.randrange(1, size + 1)
        chunks.append(data[i:i + step])
        i += step
    return chunks


def build(seed, samples, buckets, chunk):
    edges = make_edges(seed, buckets)
    vals = make_samples(seed, samples, edges)
    data = struct.pack("<%dI" % len(vals), *vals) if vals else b""
    return split(data, seed, chunk), edges, buckets


def public_cases():
    out = []
    for spec in PUBLIC:
        chunks, edges, b = build(spec["seed"], spec["samples"], spec["buckets"], spec["chunk"])
        out.append(dict(chunks=chunks, edges=edges, buckets=b))
    return out


def hidden_case():
    spec = HIDDEN
    return build(spec["seed"], spec["samples"], spec["buckets"], spec["chunk"])


def illegal_cases():
    edges = [0, 10, 20]
    body = struct.pack("<4I", 1, 5, 11, 19)
    return [
        dict(chunks=[body], edges=[0, 10, 10, 20], out=[0, 0]),
        dict(chunks=[body], edges=[0, 10, 20], out=[0, 0, 0]),
        dict(chunks=[body], edges=[0, 20, 10], out=[0, 0]),
        dict(chunks=[body], edges=[5], out=[]),
        dict(chunks=[body + b"\x01"], edges=edges, out=[0, 0]),
    ]
