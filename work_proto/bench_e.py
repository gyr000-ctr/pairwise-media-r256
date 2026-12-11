import sys
TASK = '/home/gyr/feedback/uid82237/q25_varint_prefix_stream'
sys.path.insert(0, TASK)
import time
from array import array
import cases
from _oracle import load
oracle = load()


def dec_e(chunks, out_keys, out_vals):
    nkeys = len(out_keys); nvals = len(out_vals)
    cur=0; shift=0; nb=0
    have_key=0; key=0; ni=0; pending=0
    for chunk in chunks:
        # fast path only when every byte is an independent single-byte
        # terminal varint: 1..127 (0x00 excluded -> NUL could terminate a
        # multibyte varint and must go through scalar validation).
        if not pending and chunk and max(chunk) < 128 and b'\x00' not in chunk:
            b = array('B', chunk)
            L = len(b)
            if not have_key:
                if L & 1 == 0:
                    m = L >> 1
                    if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                    out_keys[ni:ni+m] = array('q', b[0::2])
                    out_vals[ni:ni+m] = array('q', b[1::2])
                    ni += m
                else:
                    m = L >> 1
                    if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                    if m:
                        out_keys[ni:ni+m] = array('q', b[0:L-1:2])
                        out_vals[ni:ni+m] = array('q', b[1:L-1:2])
                        ni += m
                    key = b[L-1]; have_key = 1
            else:
                if L & 1 == 0:
                    m = L >> 1   # (key,b0),(b1,b2),...,(b[L-2],b[L-1]); ends at value
                    if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                    kk = array('q', [key]); kk.extend(array('q', b[1:L:2]))
                    vv = array('q', b[0:L:2])
                    out_keys[ni:ni+m] = kk
                    out_vals[ni:ni+m] = vv
                    ni += m; have_key = 0
                else:
                    m = L >> 1   # (key,b0),...,(b[L-3],b[L-2]); b[L-1] becomes new key
                    if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                    kk = array('q', [key]); kk.extend(array('q', b[1:L-1:2]))
                    vv = array('q', b[0:L-1:2])
                    out_keys[ni:ni+m] = kk
                    out_vals[ni:ni+m] = vv
                    ni += m
                    key = b[L-1]; have_key = 1
            continue
        # scalar path: multibyte bytes present, carried partial, or empty chunk
        for byte in chunk:
            cur |= (byte & 127) << shift; nb += 1
            if byte & 128:
                shift += 7; pending = 1
                if shift > 56: raise ValueError('varint too long')
                continue
            if nb > 1 and byte == 0: raise ValueError('non-canonical varint')
            pending = 0
            if have_key:
                if ni >= nkeys or ni >= nvals: raise ValueError('output too small')
                out_keys[ni] = key; out_vals[ni] = cur; ni += 1; have_key = 0
            else:
                key = cur; have_key = 1
            cur=0; shift=0; nb=0
    if nb or shift: raise ValueError('truncated varint')
    if have_key: raise ValueError('odd varint count')
    return ni


def correctness(fn):
    for spec in cases.public_cases():
        ch=spec['chunks']; cap=spec['cap']
        ok=array('q',[0])*cap; ov=array('q',[0])*cap; n1=oracle.decode_varint_stream(ch,ok,ov)
        k2=array('q',[0])*cap; v2=array('q',[0])*cap; n2=fn(ch,k2,v2)
        assert n1==n2 and ok[:n1]==k2[:n2] and ov[:n1]==v2[:n2], ('pub',spec)
    ch,count=cases.hidden_case(); cap=count+4
    ok=array('q',[0])*cap; ov=array('q',[0])*cap; n1=oracle.decode_varint_stream(ch,ok,ov)
    k2=array('q',[0])*cap; v2=array('q',[0])*cap; n2=fn(ch,k2,v2)
    assert n1==n2 and ok[:n1]==k2[:n2] and ov[:n1]==v2[:n2], 'hidden'
    for bad in cases.illegal_samples():
        try: fn([bad], array('q',[0])*8, array('q',[0])*8)
        except Exception: pass
        else: raise AssertionError('illegal accepted %r'%bad)
    assert fn([b''], array('q',[0])*2, array('q',[0])*2)==0
    assert fn([], array('q',[0])*2, array('q',[0])*2)==0
    print("correctness OK")

correctness(dec_e)
spec=cases.BENCH
chunks,count=cases.build(spec['seed'],spec['count'],spec['chunk'],spec['small']); cap=count+4
def bench(fn,reps=7):
    best=1e9
    for _ in range(reps):
        a=array('q',[0])*cap;b=array('q',[0])*cap
        t=time.perf_counter(); fn(chunks,a,b); dt=time.perf_counter()-t; best=min(best,dt)
    return best
te=bench(dec_e); to=bench(oracle.decode_varint_stream)
print("E: %.5fs rec/s %.0f  speedup %.2fx"%(te,count/te,to/te))
fast=sum(1 for c in chunks if c and max(c)<128 and b'\x00' not in c)
print("fast-capable chunks:", fast, "of", len(chunks))
