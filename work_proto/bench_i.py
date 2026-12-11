import sys
TASK = '/home/gyr/feedback/uid82237/q25_varint_prefix_stream'
sys.path.insert(0, TASK)
import time, random
from array import array
import cases
from _oracle import load
oracle = load()

_MARK = bytes([0]) * 128 + bytes([255]) * 128


def dec_i(chunks, out_keys, out_vals):
    nkeys = len(out_keys); nvals = len(out_vals)
    cur = 0; shift = 0; nb = 0
    aligned = 1; key = 0; ni = 0; pending = 0

    def emit(val):
        nonlocal ni, aligned, key
        if aligned:
            key = val; aligned = 0
        else:
            if ni >= nkeys or ni >= nvals:
                raise ValueError('output too small')
            out_keys[ni] = key; out_vals[ni] = val; ni += 1; aligned = 1

    def flush_singles(chunk, s, e):
        # every byte in [s,e) is one complete single-byte terminal varint
        nonlocal ni, aligned, key
        ln = e - s
        if ln <= 0:
            return
        if aligned:
            if ln & 1 == 0:
                m = ln >> 1
                if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                kk = array('q'); kk.extend(chunk[s:e:2])
                vv = array('q'); vv.extend(chunk[s+1:e:2])
                out_keys[ni:ni+m] = kk; out_vals[ni:ni+m] = vv; ni += m
            else:
                m = ln >> 1
                if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                if m:
                    kk = array('q'); kk.extend(chunk[s:e-1:2])
                    vv = array('q'); vv.extend(chunk[s+1:e-1:2])
                    out_keys[ni:ni+m] = kk; out_vals[ni:ni+m] = vv; ni += m
                key = chunk[e-1]; aligned = 0
        else:
            # carrying key: chunk[s] is its value
            if ln & 1 == 0:
                m = ln >> 1   # last byte becomes the new carried key
                if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                kk = array('q', [key]); kk.extend(chunk[s+1:e-1:2])
                vv = array('q'); vv.extend(chunk[s:e-1:2])
                out_keys[ni:ni+m] = kk; out_vals[ni:ni+m] = vv; ni += m
                key = chunk[e-1]; aligned = 0
            else:
                m = (ln + 1) >> 1   # ends back on a pair boundary
                if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                kk = array('q', [key]); kk.extend(chunk[s+1:e:2])
                vv = array('q'); vv.extend(chunk[s:e:2])
                out_keys[ni:ni+m] = kk; out_vals[ni:ni+m] = vv; ni += m; aligned = 1

    for chunk in chunks:
        if not chunk:
            continue
        if not pending and max(chunk) < 128:
            flush_singles(chunk, 0, len(chunk))
            continue
        marks = chunk.translate(_MARK)
        L = len(chunk); i = 0
        while i < L:
            if not pending and marks[i] == 0:
                j = i
                while j < L and marks[j] == 0:
                    j += 1
                flush_singles(chunk, i, j)
                i = j
                continue
            # scalar multibyte varint: either carried across the boundary, or
            # starting at this continuation byte; ends on its terminal byte
            while i < L:
                byte = chunk[i]
                cur |= (byte & 127) << shift
                nb += 1
                i += 1
                if byte & 128:
                    shift += 7; pending = 1
                    if shift > 56:
                        raise ValueError('varint too long')
                    if i == L:
                        break            # still open -> next chunk continues
                    continue
                if nb > 1 and byte == 0:
                    raise ValueError('non-canonical varint')
                pending = 0
                emit(cur)
                cur = 0; shift = 0; nb = 0
                break
    if nb or shift:
        raise ValueError('truncated varint')
    if not aligned:
        raise ValueError('odd varint count')
    return ni


def all_splits(data):
    outs = [[data]]
    for i in range(1, len(data)):
        outs.append([data[:i], data[i:]])
    return outs

def fuzz(fn):
    rnd = random.Random(99)
    valpool = [0,1,2,127,128,129,16383,16384,1<<20,1<<39,(1<<40)-1]
    for trial in range(250):
        n = rnd.randrange(0, 40)
        pairs = [(rnd.choice([1,2,127,128,1<<23]), rnd.choice(valpool)) for _ in range(n)]
        data = cases.encode_records(pairs)
        for ch in all_splits(data):
            cap = max(2, n+2)
            ok=array('q',[0])*cap; ov=array('q',[0])*cap
            n1=oracle.decode_varint_stream(ch,ok,ov)
            k2=array('q',[0])*cap; v2=array('q',[0])*cap
            n2=fn(ch,k2,v2)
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

fuzz(dec_i)
print("dec_i fuzz passed")
