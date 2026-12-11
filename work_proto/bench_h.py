import sys
TASK = '/home/gyr/feedback/uid82237/q25_varint_prefix_stream'
sys.path.insert(0, TASK)
import time, random
from array import array
import cases
from _oracle import load
oracle = load()

# translation table: terminal bytes (0..127) -> 0, continuation (128..255) -> 255
_MARK = bytes([0]) * 128 + bytes([255]) * 128


def dec_h(chunks, out_keys, out_vals):
    nkeys = len(out_keys); nvals = len(out_vals)
    cur=0; shift=0; nb=0
    aligned=1; key=0; ni=0
    pending=0
    for chunk in chunks:
        if not chunk:
            continue
        # whole-chunk C fast path when no multibyte byte present
        if not pending and max(chunk) < 128:
            L = len(chunk)
            if aligned:
                # pair from index 0
                if L & 1 == 0:
                    m = L >> 1
                    if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                    kk=array('q'); kk.extend(chunk[0::2])
                    vv=array('q'); vv.extend(chunk[1::2])
                    out_keys[ni:ni+m]=kk; out_vals[ni:ni+m]=vv; ni+=m
                    continue
                # odd: last single byte becomes a carried key
                m = L >> 1
                if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                if m:
                    kk=array('q'); kk.extend(chunk[0:L-1:2])
                    vv=array('q'); vv.extend(chunk[1:L-1:2])
                    out_keys[ni:ni+m]=kk; out_vals[ni:ni+m]=vv; ni+=m
                key = chunk[L-1]; aligned=0
                continue
            # not aligned: carrying a key; first byte is its value
            if L & 1 == 0:
                m = L >> 1   # (key,b0),(b1,b2)... ends on a value
                if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                kk=array('q',[key]); kk.extend(chunk[1:L:2])
                vv=array('q'); vv.extend(chunk[0:L:2])
                out_keys[ni:ni+m]=kk; out_vals[ni:ni+m]=vv; ni+=m; aligned=1
                continue
            m = L >> 1       # (key,b0)... last byte becomes new key
            if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
            kk=array('q',[key]); kk.extend(chunk[1:L-1:2])
            vv=array('q'); vv.extend(chunk[0:L-1:2])
            out_keys[ni:ni+m]=kk; out_vals[ni:ni+m]=vv; ni+=m
            key=chunk[L-1]; aligned=0
            continue

        # general path: segment the chunk; scalar over multibyte varints,
        # bulk over runs of single-byte terminals.
        marks = chunk.translate(_MARK)
        L = len(chunk)
        i = 0
        # flush a run of single-byte terminals [seg_start, i) with parity state
        def flush_singles(seg_start, end):
            nonlocal ni, aligned, key
            ln = end - seg_start
            if ln <= 0:
                return
            if aligned:
                if ln & 1 == 0:
                    m = ln >> 1
                    if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                    kk=array('q'); kk.extend(chunk[seg_start:end:2])
                    vv=array('q'); vv.extend(chunk[seg_start+1:end:2])
                    out_keys[ni:ni+m]=kk; out_vals[ni:ni+m]=vv; ni+=m
                else:
                    m = ln >> 1
                    if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                    if m:
                        kk=array('q'); kk.extend(chunk[seg_start:end-1:2])
                        vv=array('q'); vv.extend(chunk[seg_start+1:end-1:2])
                        out_keys[ni:ni+m]=kk; out_vals[ni:ni+m]=vv; ni+=m
                    key = chunk[end-1]; aligned=0
            else:
                if ln & 1 == 0:
                    m = ln >> 1
                    if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                    kk=array('q',[key]); kk.extend(chunk[seg_start+1:end:2])
                    vv=array('q'); vv.extend(chunk[seg_start:end:2])
                    out_keys[ni:ni+m]=kk; out_vals[ni:ni+m]=vv; ni+=m; aligned=1
                else:
                    m = ln >> 1
                    if ni+m > nkeys or ni+m > nvals: raise ValueError('output too small')
                    kk=array('q',[key]); kk.extend(chunk[seg_start+1:end-1:2])
                    vv=array('q'); vv.extend(chunk[seg_start:end-1:2])
                    out_keys[ni:ni+m]=kk; out_vals[ni:ni+m]=vv; ni+=m
                    key=chunk[end-1]; aligned=0

        seg_start = 0
        while i < L:
            if marks[i] == 0:
                i += 1
                continue
            # flush single-byte run before this continuation byte
            flush_singles(seg_start, i)
            # scalar-decode one (possibly cross-chunk) multibyte varint
            while True:
                byte = chunk[i]
                cur |= (byte & 127) << shift
                nb += 1
                if byte & 128:
                    shift += 7; pending=1
                    if shift > 56: raise ValueError('varint too long')
                    i += 1
                    if i >= L:
                        break          # open varint continues in next chunk
                    continue
                # terminal
                if nb > 1 and byte == 0: raise ValueError('non-canonical varint')
                pending=0
                if aligned:
                    key=cur; aligned=0
                else:
                    if ni>=nkeys or ni>=nvals: raise ValueError('output too small')
                    out_keys[ni]=key; out_vals[ni]=cur; ni+=1; aligned=1
                cur=0; shift=0; nb=0
                i += 1
                break
            seg_start = i
        flush_singles(seg_start, L)
    if nb or shift:
        raise ValueError('truncated varint')
    if not aligned:
        raise ValueError('odd varint count')
    return ni


def all_splits(data):
    outs=[[data]]
    for i in range(1,len(data)): outs.append([data[:i],data[i:]])
    return outs

def fuzz(fn):
    rnd=random.Random(99)
    valpool=[0,1,2,127,128,129,16383,16384,1<<20,1<<39,(1<<40)-1]
    for trial in range(200):
        n=rnd.randrange(0,40)
        pairs=[(rnd.choice([1,2,127,128,1<<23]), rnd.choice(valpool)) for _ in range(n)]
        data=cases.encode_records(pairs)
        for ch in all_splits(data):
            cap=max(2,n+2)
            ok=array('q',[0])*cap;ov=array('q',[0])*cap;n1=oracle.decode_varint_stream(ch,ok,ov)
            k2=array('q',[0])*cap;v2=array('q',[0])*cap;n2=fn(ch,k2,v2)
            assert n1==n2 and ok[:n1]==k2[:n2] and ov[:n1]==v2[:n2],(trial,ch)
    for trial in range(200):
        n=rnd.randrange(1,60)
        pairs=[(rnd.randrange(1,1<<24),rnd.randrange(0,1<<40)) for _ in range(n)]
        data=cases.encode_records(pairs)
        nc=rnd.randrange(0,6)
        cuts=sorted(rnd.sample(range(1,len(data)),min(nc,len(data)-1))) if len(data)>1 else []
        ch=[];prev=0
        for c in cuts: ch.append(data[prev:c]);prev=c
        ch.append(data[prev:])
        cap=n+2
        ok=array('q',[0])*cap;ov=array('q',[0])*cap;n1=oracle.decode_varint_stream(ch,ok,ov)
        k2=array('q',[0])*cap;v2=array('q',[0])*cap;n2=fn(ch,k2,v2)
        assert n1==n2 and ok[:n1]==k2[:n2] and ov[:n1]==v2[:n2],('multi',trial)
    print("fuzz OK")

fuzz(dec_h)
print("H fuzz passed")
