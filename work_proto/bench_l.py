import sys
TASK = '/home/gyr/feedback/uid82237/q25_varint_prefix_stream'
sys.path.insert(0, TASK)
import time, random
from array import array
import cases
from _oracle import load
oracle = load()

_MARK = bytes([0]) * 128 + bytes([255]) * 128


def dec_l(chunks, out_keys, out_vals, SCRATCH=512):
    nkeys = len(out_keys); nvals = len(out_vals)
    cur = 0; shift = 0; nb = 0
    aligned = 1; key = 0; ni = 0; pending = 0
    sk = array('q')          # buffered complete-pair keys
    sv = array('q')          # buffered complete-pair values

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

    def emit(val):
        nonlocal aligned, key
        if aligned:
            key = val; aligned = 0
        else:
            sk.append(key); sv.append(val)
            if len(sk) >= SCRATCH:
                flush()
            aligned = 1

    for chunk in chunks:
        if not chunk:
            continue
        if not pending and max(chunk) < 128:
            L = len(chunk); i = 0
            if not aligned:
                emit(chunk[0]); i = 1      # closes carried key -> one pair
            # now aligned; bulk whole pairs
            while i + 1 < L:
                sk.append(chunk[i]); sv.append(chunk[i+1])
                i += 2
                if len(sk) >= SCRATCH:
                    flush()
            if i < L:
                key = chunk[i]; aligned = 0
            continue

        marks = chunk.translate(_MARK)
        L = len(chunk); i = 0
        while i < L:
            if not pending and marks[i] == 0:
                j = i
                while j < L and marks[j] == 0:
                    j += 1
                # single-byte run [i,j); same pair logic as pure path
                p = i
                if not aligned:
                    emit(chunk[p]); p += 1
                while p + 1 < j:
                    sk.append(chunk[p]); sv.append(chunk[p+1]); p += 2
                    if len(sk) >= SCRATCH:
                        flush()
                if p < j:
                    key = chunk[p]; aligned = 0
                i = j
                continue
            # scalar multibyte varint (may span chunk boundary)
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
                emit(cur)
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

fuzz(dec_l)
print("dec_l fuzz passed")
