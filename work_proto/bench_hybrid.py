import sys
TASK = '/home/gyr/feedback/uid82237/q25_varint_prefix_stream'
sys.path.insert(0, TASK)
import time
from array import array
import cases
from _oracle import load
oracle = load()


def dec_hybrid(chunks, out_keys, out_vals):
    nkeys = len(out_keys)
    nvals = len(out_vals)
    # scalar varint state
    cur = 0; shift = 0; nb = 0
    have_key = 0; key = 0
    ni = 0
    pending = 0           # 1 iff a multibyte varint spans a chunk boundary
    for chunk in chunks:
        # bulk fast path: aligned at a key boundary, no carried partial
        # varint, whole chunk consists solely of independent single-byte
        # terminal varints (every byte < 0x80, and no NUL which could close a
        # multibyte varint), even length => complete key/value pairs.
        if (not pending and not have_key and len(chunk) & 1 == 0
                and (not chunk or (max(chunk) < 128 and b'\x00' not in chunk))):
            m = len(chunk) >> 1
            if ni + m > nkeys or ni + m > nvals:
                raise ValueError('output too small')
            b = array('B', chunk)
            out_keys[ni:ni + m] = array('q', b[0::2])
            out_vals[ni:ni + m] = array('q', b[1::2])
            ni += m
            continue
        for byte in chunk:
            cur |= (byte & 127) << shift
            nb += 1
            if byte & 128:
                shift += 7
                pending = 1
                if shift > 56:
                    raise ValueError('varint too long')
                continue
            # terminal byte: canonical check mirrors oracle
            if nb > 1 and byte == 0:
                raise ValueError('non-canonical varint')
            pending = 0
            if have_key:
                if ni >= nkeys or ni >= nvals:
                    raise ValueError('output too small')
                out_keys[ni] = key
                out_vals[ni] = cur
                ni += 1
                have_key = 0
            else:
                key = cur
                have_key = 1
            cur = 0; shift = 0; nb = 0
    if nb or shift:
        raise ValueError('truncated varint')
    if have_key:
        raise ValueError('odd varint count')
    return ni


def correctness(fn):
    # public + hidden equivalence
    for spec in cases.public_cases():
        ch = spec['chunks']; cap = spec['cap']
        ok = array('q',[0])*cap; ov = array('q',[0])*cap
        n1 = oracle.decode_varint_stream(ch, ok, ov)
        k2 = array('q',[0])*cap; v2 = array('q',[0])*cap
        n2 = fn(ch, k2, v2)
        assert n1 == n2 and ok[:n1] == k2[:n2] and ov[:n1] == v2[:n2], ('pub',spec)
    ch, count = cases.hidden_case(); cap = count+4
    ok = array('q',[0])*cap; ov = array('q',[0])*cap
    n1 = oracle.decode_varint_stream(ch, ok, ov)
    k2 = array('q',[0])*cap; v2 = array('q',[0])*cap
    n2 = fn(ch, k2, v2)
    assert n1 == n2 and ok[:n1] == k2[:n2] and ov[:n1] == v2[:n2], 'hidden'
    # illegal must raise
    for bad in cases.illegal_samples():
        try:
            fn([bad], array('q',[0])*8, array('q',[0])*8)
        except Exception:
            pass
        else:
            raise AssertionError('illegal accepted: %r' % bad)
    # empty
    assert fn([b''], array('q',[0])*2, array('q',[0])*2) == 0
    # empty list
    assert fn([], array('q',[0])*2, array('q',[0])*2) == 0
    print("correctness OK")

correctness(dec_hybrid)

spec = cases.BENCH
chunks, count = cases.build(spec['seed'], spec['count'], spec['chunk'], spec['small'])
cap = count+4
def bench(fn, reps=7):
    best=1e9
    for _ in range(reps):
        a=array('q',[0])*cap; b=array('q',[0])*cap
        t=time.perf_counter(); fn(chunks,a,b); dt=time.perf_counter()-t
        best=min(best,dt)
    return best
th=bench(dec_hybrid); to=bench(oracle.decode_varint_stream)
print("hybrid: %.5fs rec/s %.0f" % (th,count/th))
print("oracle: %.5fs rec/s %.0f" % (to,count/to))
print("speedup: %.2fx (need 3.0)" % (to/th))

# how many chunks hit fast vs scalar path?
fast=scalar=0
pend=0
for c in chunks:
    if not pend and (len(c)&1)==0 and b'\x80' not in c:
        fast+=1
    else:
        scalar+=1
print("fast chunks=%d scalar chunks=%d total=%d"%(fast,scalar,len(chunks)))
