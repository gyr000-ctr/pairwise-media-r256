"""梯度分片语料：种子生成，含重复分片与跨量级分量。"""
import random
import struct

BENCH = dict(seed=4407, dim=512, shards=64, dup=8)
PUBLIC = [
    dict(seed=21, dim=8, shards=8, dup=2),
    dict(seed=22, dim=32, shards=16, dup=5),
    dict(seed=23, dim=64, shards=48, dup=6),
]
HIDDEN = dict(seed=9421, dim=128, shards=96, dup=9)

BIG = 1e16


def build(seed, dim, shards, dup):
    rnd = random.Random(seed)
    out = []
    for sid in range(shards):
        vals = []
        for j in range(dim):
            p = (sid + j) % 8
            if p == 0:
                vals.append(BIG)
            elif p == 4:
                vals.append(-BIG)
            else:
                vals.append(1.0 + (j % 5) * 0.25)
        out.append((sid, struct.pack("<%df" % dim, *vals)))
    for t in range(dup):
        sid = rnd.randrange(shards)
        junk = struct.pack("<%df" % dim, *[(t + 1) * 1000.0] * dim)
        out.insert(rnd.randrange(len(out) + 1), (sid, junk))
    rnd.shuffle(out)
    return out


def public_cases():
    return [dict(shards=build(s["seed"], s["dim"], s["shards"], s["dup"]), dim=s["dim"]) for s in PUBLIC]


def hidden_case():
    spec = HIDDEN
    return build(spec["seed"], spec["dim"], spec["shards"], spec["dup"]), spec["dim"]


def illegal_cases(dim):
    good = struct.pack("<%df" % dim, *([1.0] * dim))
    return [
        [(0, good[:-4])],
        [(0, good + b"\x00\x00\x00\x00")],
        [(-1, good)],
        [(0, good), (1, good[:4 * (dim - 1)])],
    ]
