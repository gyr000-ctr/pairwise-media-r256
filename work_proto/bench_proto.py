import sys
TASK = '/home/gyr/feedback/uid82237/q25_varint_prefix_stream'
sys.path.insert(0, TASK)
import time
import tracemalloc
from array import array
import cases
from _oracle import load

oracle = load()

# ---------- candidate A: scalar streaming, key-buffered, tight loop ----------
def dec_a(chunks, out_keys, out_vals):
    cur = 0
    shift = 0
    nb = 0
    have_key = 0
    key = 0
    ni = 0
    nkeys = len(out_keys)
    nvals = len(out_vals)
    for data in chunks:
        for b in data:
            cur |= (b & 127) << shift
            nb += 1
            if b & 128:
                shift += 7
                if shift > 56:
                    raise ValueError('varint too long')
                continue
            if nb > 1 and b == 0:
                raise ValueError('non-canonical varint')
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
            cur = 0
            shift = 0
            nb = 0
    if nb or shift:
        raise ValueError('truncated varint')
    if not have_key:
        return ni
    raise ValueError('odd varint count')

# ---------- candidate B: scalar streaming but parity via list then bulk ----------
def dec_b(chunks, out_keys, out_vals):
    cur = 0
    shift = 0
    nb = 0
    idx = 0
    nkeys = len(out_keys)
    nvals = len(out_vals)
    target = out_keys
    for data in chunks:
        for b in data:
            cur |= (b & 127) << shift
            nb += 1
            if b & 128:
                shift += 7
                if shift > 56:
                    raise ValueError('varint too long')
                continue
            if nb > 1 and b == 0:
                raise ValueError('non-canonical varint')
            if target is out_keys:
                if idx >= nkeys:
                    raise ValueError('output too small')
                target[idx] = cur
                target = out_vals
            else:
                if idx >= nvals:
                    raise ValueError('output too small')
                target[idx] = cur
                target = out_keys
                idx += 1
            cur = 0
            shift = 0
            nb = 0
    if nb or shift:
        raise ValueError('truncated varint')
    if target is out_keys:
        return idx
    raise ValueError('odd varint count')

# ---------- candidate C: bytearray scratch buffer, bulk flush via slices ----------
def dec_c(chunks, out_keys, out_vals, FLUSH=512):
    cur = 0
    shift = 0
    nb = 0
    have_key = 0
    key = 0
    ni = 0
    nkeys = len(out_keys)
    nvals = len(out_vals)
    sk = array('q')
    sv = array('q')
    append_k = sk.append
    append_v = sv.append
    for data in chunks:
        for b in data:
            cur |= (b & 127) << shift
            nb += 1
            if b & 128:
                shift += 7
                if shift > 56:
                    raise ValueError('varint too long')
                continue
            if nb > 1 and b == 0:
                raise ValueError('non-canonical varint')
            if have_key:
                append_k(key)
                append_v(cur)
                have_key = 0
                if len(sk) >= FLUSH:
                    m = len(sk)
                    if ni + m > nkeys or ni + m > nvals:
                        raise ValueError('output too small')
                    out_keys[ni:ni+m] = sk
                    out_vals[ni:ni+m] = sv
                    ni += m
                    sk = array('q'); sv = array('q')
                    append_k = sk.append; append_v = sv.append
            else:
                key = cur
                have_key = 1
            cur = 0
            shift = 0
            nb = 0
    if nb or shift:
        raise ValueError('truncated varint')
    if have_key:
        raise ValueError('odd varint count')
    m = len(sk)
    if ni + m > nkeys or ni + m > nvals:
        raise ValueError('output too small')
    if m:
        out_keys[ni:ni+m] = sk
        out_vals[ni:ni+m] = sv
    return ni + m

CANDS = {'A': dec_a, 'B': dec_b, 'C': dec_c}


def correctness(fn):
    for spec in cases.public_cases():
        ch = spec['chunks']; cap = spec['cap']
        ok = array('q',[0])*cap; ov = array('q',[0])*cap
        n1 = oracle.decode_varint_stream(ch, ok, ov)
        k2 = array('q',[0])*cap; v2 = array('q',[0])*cap
        n2 = fn(ch, k2, v2)
        assert n1 == n2 and ok[:n1] == k2[:n2] and ov[:n1] == v2[:n2], spec
    ch, count = cases.hidden_case()
    cap = count + 4
    ok = array('q',[0])*cap; ov = array('q',[0])*cap
    n1 = oracle.decode_varint_stream(ch, ok, ov)
    k2 = array('q',[0])*cap; v2 = array('q',[0])*cap
    n2 = fn(ch, k2, v2)
    assert n1 == n2 and ok[:n1] == k2[:n2] and ov[:n1] == v2[:n2], 'hidden'
    # illegal
    for bad in cases.illegal_samples():
        try:
            fn([bad], array('q',[0])*8, array('q',[0])*8)
        except Exception:
            pass
        else:
            raise AssertionError('illegal accepted')
    # empty
    assert fn([b''], array('q',[0])*2, array('q',[0])*2) == 0


def bench(fn, chunks, cap, reps=5):
    ok = array('q',[0])*cap; ov = array('q',[0])*cap
    best = 1e9
    for _ in range(reps):
        t = time.perf_counter(); fn(chunks, ok, ov); dt = time.perf_counter()-t
        best = min(best, dt)
    return best

spec = cases.BENCH
chunks, count = cases.build(spec['seed'], spec['count'], spec['chunk'], spec['small'])
cap = count + 4
for name, fn in CANDS.items():
    correctness(fn)
    t = bench(fn, chunks, cap)
    tracemalloc.start()
    fn(chunks, array('q',[0])*cap, array('q',[0])*cap)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print('cand %s: %.4fs  rec/s %.0f  peak %d B' % (name, t, count/t, peak))

to = bench(oracle.decode_varint_stream, chunks, cap)
print('oracle   : %.4fs  rec/s %.0f  (need <= %.5fs for 3x)' % (to, count/to, to/3))
