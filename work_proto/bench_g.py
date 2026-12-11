import sys
TASK = '/home/gyr/feedback/uid82237/q25_varint_prefix_stream'
sys.path.insert(0, TASK)
import time, random
from array import array
import cases
from _oracle import load
oracle = load()


def dec_g(chunks, out_keys, out_vals):
    nkeys = len(out_keys); nvals = len(out_vals)
    cur=0; shift=0; nb=0
    aligned=1; key=0; ni=0
    pending=0
    for chunk in chunks:
        # C-level fast path: on a pair boundary, no open multibyte varint, and
        # the whole chunk holds independent single-byte terminal varints
        # (every byte < 0x80; a NUL byte is the legal one-byte value 0). Even
        # length => whole key/value pairs. Multibyte runs (any byte >= 0x80)
        # and carried partials always go through the scalar state machine.
        if (aligned and not pending and chunk and (len(chunk) & 1) == 0
                and max(chunk) < 128):
            m = len(chunk) >> 1
            if ni+m > nkeys or ni+m > nvals:
                raise ValueError('output too small')
            kk = array('q'); kk.extend(chunk[0::2])
            vv = array('q'); vv.extend(chunk[1::2])
            out_keys[ni:ni+m] = kk
            out_vals[ni:ni+m] = vv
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
            if nb > 1 and byte == 0:
                raise ValueError('non-canonical varint')
            pending = 0
            if aligned:
                key = cur
                aligned = 0
            else:
                if ni >= nkeys or ni >= nvals:
                    raise ValueError('output too small')
                out_keys[ni] = key
                out_vals[ni] = cur
                ni += 1
                aligned = 1
            cur=0; shift=0; nb=0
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
    # include zero values and single-byte edge values
    valpool = [0,1,2,127,128,129,16383,16384, 1<<20, 1<<39, (1<<40)-1]
    for trial in range(300):
        n = rnd.randrange(0, 40)
        pairs = [(rnd.choice([1,2,127,128, 1<<23]), rnd.choice(valpool)) for _ in range(n)]
        data = cases.encode_records(pairs)
        for ch in all_splits(data):
            cap = max(2, n+2)
            ok=array('q',[0])*cap; ov=array('q',[0])*cap
            n1=oracle.decode_varint_stream(ch,ok,ov)
            k2=array('q',[0])*cap; v2=array('q',[0])*cap
            n2=fn(ch,k2,v2)
            assert n1==n2 and ok[:n1]==k2[:n2] and ov[:n1]==v2[:n2], (trial,ch)
    for trial in range(300):
        n = rnd.randrange(1, 60)
        pairs = [(rnd.randrange(1,1<<24), rnd.randrange(0,1<<40)) for _ in range(n)]
        data = cases.encode_records(pairs)
        nc = rnd.randrange(0, 6)
        cuts = sorted(rnd.sample(range(1,len(data)), min(nc,len(data)-1))) if len(data)>1 else []
        ch=[]; prev=0
        for c in cuts: ch.append(data[prev:c]); prev=c
        ch.append(data[prev:])
        cap=n+2
        ok=array('q',[0])*cap; ov=array('q',[0])*cap; n1=oracle.decode_varint_stream(ch,ok,ov)
        k2=array('q',[0])*cap; v2=array('q',[0])*cap; n2=fn(ch,k2,v2)
        assert n1==n2 and ok[:n1]==k2[:n2] and ov[:n1]==v2[:n2], ('multi',trial)
    print("fuzz OK")

fuzz(dec_g)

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

correctness(dec_g)
spec=cases.BENCH
chunks,count=cases.build(spec['seed'],spec['count'],spec['chunk'],spec['small']); cap=count+4
def bench(fn,reps=10):
    best=1e9
    for _ in range(reps):
        a=array('q',[0])*cap;b=array('q',[0])*cap
        t=time.perf_counter(); fn(chunks,a,b); dt=time.perf_counter()-t; best=min(best,dt)
    return best
tg=bench(dec_g); to=bench(oracle.decode_varint_stream)
print("G: %.5fs rec/s %.0f  speedup %.2fx"%(tg,count/tg,to/tg))
