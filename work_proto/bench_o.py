import sys
TASK = '/home/gyr/feedback/uid82237/q25_varint_prefix_stream'
sys.path.insert(0, TASK)
import time, random
from array import array
import cases
from _oracle import load
oracle = load()

_MARK = bytes([0]) * 128 + bytes([255]) * 128


def dec_o(chunks, out_keys, out_vals, SCRATCH=320):
    nkeys = len(out_keys); nvals = len(out_vals)
    cur = 0; shift = 0; nb = 0
    aligned = 1; key = 0; ni = 0; pending = 0
    sk = array('q')
    sv = array('q')
    sk_extend = sk.extend
    sv_extend = sv.extend

    def flush():
        nonlocal ni
        h = len(sk)
        if h == 0:
            return
        if ni + h > nkeys or ni + h > nvals:
            raise ValueError('output too small')
        out_keys[ni:ni+h] = sk
        out_vals[ni:ni+h] = sv
        ni += h
        del sk[:]; del sv[:]

    def push_pair(k, v):
        sk.append(k); sv.append(v)
        if len(sk) >= SCRATCH:
            flush()

    for chunk in chunks:
        if not chunk:
            continue
        marks = chunk.translate(_MARK)
        if not pending and b'\xff' not in marks:
            # whole chunk: independent single-byte terminal varints
            rl = len(chunk); start = 0
            if not aligned:
                push_pair(key, chunk[0]); aligned = 1; start = 1
            rem = rl - start
            if rem & 1:
                body = chunk[start:rl-1]; carried = chunk[rl-1]
            else:
                body = chunk[start:rl]; carried = -1
            if body:
                sk_extend(body[0::2]); sv_extend(body[1::2])
                if len(sk) >= SCRATCH:
                    flush()
            if carried >= 0:
                key = carried; aligned = 0
            continue

        L = len(chunk); i = 0
        while i < L:
            if not pending and marks[i] == 0:
                j = marks.find(b'\xff', i)
                if j < 0:
                    j = L
                # single-byte terminal run [i,j)
                rl = j - i; start = i
                if not aligned:
                    push_pair(key, chunk[i]); aligned = 1; start = i + 1
                rem = (j - start)
                if rem & 1:
                    body = chunk[start:j-1]; carried = chunk[j-1]
                else:
                    body = chunk[start:j]; carried = -1
                if body:
                    sk_extend(body[0::2]); sv_extend(body[1::2])
                    if len(sk) >= SCRATCH:
                        flush()
                if carried >= 0:
                    key = carried; aligned = 0
                i = j
                continue
            # scalar multibyte varint, possibly spanning the chunk boundary
            while i < L:
                byte = chunk[i]
                cur |= (byte & 127) << shift; nb += 1; i += 1
                if byte & 128:
                    shift += 7; pending = 1
                    if shift > 56: raise ValueError('varint too long')
                    if i == L: break
                    continue
                if nb > 1 and byte == 0: raise ValueError('non-canonical varint')
                pending = 0
                if aligned:
                    key = cur; aligned = 0
                else:
                    push_pair(key, cur); aligned = 1
                cur = 0; shift = 0; nb = 0
                break
    if nb or shift: raise ValueError('truncated varint')
    if not aligned: raise ValueError('odd varint count')
    flush()
    return ni


def all_splits(data):
    return [[data]] + [[data[:i], data[i:]] for i in range(1, len(data))]

def fuzz(fn):
    rnd = random.Random(99)
    valpool = [0,1,2,127,128,129,16383,16384,1<<20,1<<39,(1<<40)-1]
    for trial in range(250):
        n = rnd.randrange(0, 40)
        pairs = [(rnd.choice([1,2,127,128,1<<23]), rnd.choice(valpool)) for _ in range(n)]
        data = cases.encode_records(pairs)
        for ch in all_splits(data):
            cap = max(2, n+2)
            ok=array('q',[0])*cap; ov=array('q',[0])*cap; n1=oracle.decode_varint_stream(ch,ok,ov)
            k2=array('q',[0])*cap; v2=array('q',[0])*cap; n2=fn(ch,k2,v2)
            assert n1==n2 and ok[:n1]==k2[:n2] and ov[:n1]==v2[:n2], (trial,[c.hex() for c in ch])
    for trial in range(250):
        n = rnd.randrange(1, 60)
        pairs = [(rnd.randrange(1,1<<24), rnd.randrange(0,1<<40)) for _ in range(n)]
        data = cases.encode_records(pairs)
        nc = rnd.randrange(0, 7)
        cuts = sorted(rnd.sample(range(1,len(data)), min(nc,len(data)-1))) if len(data)>1 else []
        ch=[]; prev=0
        for c in cuts: ch.append(data[prev:c]); prev=c
        ch.append(data[prev:])
        cap=n+2
        ok=array('q',[0])*cap; ov=array('q',[0])*cap; n1=oracle.decode_varint_stream(ch,ok,ov)
        k2=array('q',[0])*cap; v2=array('q',[0])*cap; n2=fn(ch,k2,v2)
        assert n1==n2 and ok[:n1]==k2[:n2] and ov[:n1]==v2[:n2], ('multi',trial)
    print("fuzz OK")

fuzz(dec_o)
print("dec_o fuzz passed")
