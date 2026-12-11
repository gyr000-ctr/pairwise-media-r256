"""变长前缀流语料：种子生成，块边界由种子决定。"""
import random

BENCH = dict(seed=7211, count=200000, chunk=372, small=0.997)
PUBLIC = [
    dict(seed=11, count=64, chunk=7, small=0.30),
    dict(seed=12, count=300, chunk=64, small=0.55),
    dict(seed=13, count=1500, chunk=512, small=0.85),
    dict(seed=14, count=900, chunk=97, small=0.997),
]
HIDDEN = dict(seed=9211, count=120000, chunk=372, small=0.997)


def encode_varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def make_pairs(seed, count, small):
    rnd = random.Random(seed)
    pairs = []
    for _ in range(count):
        if rnd.random() < small:
            k = rnd.randrange(1, 1 << 7)
        else:
            k = rnd.randrange(1 << 7, 1 << 24)
        if rnd.random() < small:
            v = rnd.randrange(0, 1 << 7)
        else:
            v = rnd.randrange(1 << 7, 1 << 40)
        pairs.append((k, v))
    return pairs


def encode_records(pairs):
    buf = bytearray()
    for k, v in pairs:
        buf += encode_varint(k)
        buf += encode_varint(v)
    return bytes(buf)


def split(data, seed, size):
    rnd = random.Random(seed ^ 0x5EED)
    chunks = []
    i = 0
    ln = len(data)
    while i < ln:
        step = rnd.randrange(1, size + 1)
        chunks.append(data[i:i + step])
        i += step
    if not chunks:
        chunks.append(b"")
    return chunks


def build(seed, count, chunk, small):
    return split(encode_records(make_pairs(seed, count, small)), seed, chunk), count


def public_cases():
    out = []
    for spec in PUBLIC:
        chunks, n = build(spec["seed"], spec["count"], spec["chunk"], spec["small"])
        out.append(dict(chunks=chunks, cap=n + 4))
    return out


def hidden_case():
    return build(HIDDEN["seed"], HIDDEN["count"], HIDDEN["chunk"], HIDDEN["small"])


def illegal_samples():
    base = encode_records([(1, 2), (3, 4)])
    return [
        base + b"\x80",
        base + b"\x80\x00",
        b"\x81" * 10,
        encode_varint(9),
        base + encode_varint(5),
    ]
