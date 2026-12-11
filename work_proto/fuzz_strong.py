import sys
TASK = '/home/gyr/feedback/uid82237/q25_varint_prefix_stream'
sys.path.insert(0, TASK)
import random
from array import array
import cases
from _oracle import load
oracle = load()
src = open('/home/gyr/feedback/uid82237/work_proto/bench_o.py').read().split('def all_splits')[0]
ns = {}; exec(src, ns); dec_o = ns['dec_o']

def call_oracle(ch, cap):
    try:
        ok = array('q',[0])*cap; ov = array('q',[0])*cap
        n = oracle.decode_varint_stream(ch, ok, ov)
        return ('ok', n, ok[:n], ov[:n])
    except Exception as e:
        return ('err', type(e).__name__, str(e))

def call_cand(ch, cap):
    try:
        k = array('q',[0])*cap; v = array('q',[0])*cap
        n = dec_o(ch, k, v)
        return ('ok', n, k[:n], v[:n])
    except Exception as e:
        return ('err', type(e).__name__, str(e))

rnd = random.Random(2024)
fails = 0; trials = 0
# 1) exhaustive single-cut on many random record streams with edge values
edge_vals = [0,1,2,63,64,127,128,129,16383,16384, 1<<14, 1<<21, 1<<28, 1<<35,
             (1<<40)-1, 1<<39, 16385, 8192]
for t in range(400):
    n = rnd.randrange(0, 25)
    pairs = [(rnd.choice([1,2,127,128, 1<<23, 1<<7]), rnd.choice(edge_vals)) for _ in range(n)]
    data = cases.encode_records(pairs)
    cuts = [0] + rnd.sample(range(1, max(2,len(data)+1)), min(rnd.randrange(0,8), max(0,len(data)-1)))
    cuts = sorted(set(cuts))
    # build a random multi-partition
    parts = rnd.randrange(1, 5)
    if len(data) >= parts:
        bounds = sorted(rnd.sample(range(1,len(data)), parts-1)) if parts>1 else []
        ch=[]; prev=0
        for bnd in bounds: ch.append(data[prev:bnd]); prev=bnd
        ch.append(data[prev:])
    else:
        ch = [data]
    cap = max(2, n+2)
    r1 = call_oracle(ch, cap); r2 = call_cand(ch, cap)
    trials += 1
    if r1[0] != r2[0] or (r1[0]=='ok' and (r1[1:] != r2[1:])) or (r1[0]=='err' and r1[1]!=r2[1]):
        fails += 1
        if fails <= 5:
            print("MISMATCH", r1, r2, [c.hex() for c in ch])
# 2) tiny chunk sizes 1..4 over a fixed multibyte-heavy stream
pairs = [(rnd.randrange(1,1<<24), rnd.randrange(0,1<<40)) for _ in range(200)]
data = cases.encode_records(pairs)
for size in range(1, 6):
    ch = [data[i:i+size] for i in range(0, len(data), size)]
    cap = 205
    r1 = call_oracle(ch, cap); r2 = call_cand(ch, cap)
    trials += 1
    if r1[0] != r2[0] or (r1[0]=='ok' and r1[1:] != r2[1:]):
        fails += 1; print("SIZE MISMATCH", size, r1, r2)
# 3) crafted malformed byte streams, every cut point
malformed = [
    b'\x80',                       # truncated single continuation
    b'\x80\x80',                   # truncated run
    b'\x81'*10,                    # too long (10 continuations)
    b'\x81'*9 + b'\x01',           # 10-byte varint -> shift exceeds
    b'\x80\x00',                   # non-canonical 2-byte zero
    b'\xff'*8 + b'\x7f',           # max-length canonical 9-byte
    b'\x80\x80\x80\x80\x80\x80\x80\x80\x01',  # 9-byte canonical
    b'\x80\x80\x80\x80\x80\x80\x80\x80\x80\x01',  # 10-byte -> too long
    cases.encode_records([(1,2)]) + b'\x80',
    cases.encode_varint(9),        # odd count (single varint)
    b'\x00',                       # one zero varint -> odd count
    b'\x00\x00',                   # pair (0,0)
    b'',
]
for m in malformed:
    if not m:
        chs = [[b''], []]
    else:
        chs = [[m]] + [[m[:i], m[i:]] for i in range(1, len(m))]
    for ch in chs:
        r1 = call_oracle(ch, 16); r2 = call_cand(ch, 16)
        trials += 1
        if r1[0] != r2[0] or (r1[0]=='err' and r1[1] != r2[1]):
            fails += 1
            if fails <= 10: print("MALFORM MISMATCH", [c.hex() for c in ch], r1, r2)
# 4) output-too-small behavior parity
pairs = [(1,2),(3,4),(5,6)]
data = cases.encode_records(pairs)
for cap in range(0, 6):
    r1 = call_oracle([data], max(1,cap)); r2 = call_cand([data], max(1,cap))
    trials += 1
    if r1[0] != r2[0] or (r1[0]=='err' and r1[1]!=r2[1]):
        fails += 1; print("CAP MISMATCH", cap, r1, r2)
print("trials=%d fails=%d"%(trials, fails))
