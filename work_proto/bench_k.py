import sys
TASK = '/home/gyr/feedback/uid82237/q25_varint_prefix_stream'
sys.path.insert(0, TASK)
import time, random
from array import array
import cases
from _oracle import load
oracle = load()

_MARK = bytes([0]) * 128 + bytes([255]) * 128


def dec_k(chunks, out_keys, out_vals, SCRATCH=768):
    nkeys = len(out_keys); nvals = len(out_vals)
    cur = 0; shift = 0; nb = 0
    aligned = 1; key = 0; ni = 0; pending = 0
    # byte scratch: single-byte terminals accumulated in stream order; when
    # aligned it holds whole pairs (even length). Flushed in one C-level pass.
    scratch = bytearray()

    def flush_scratch():
        nonlocal ni, aligned, key
        ln = len(scratch)
        if ln == 0:
            return
        if not aligned:
            # cannot flush an odd tail; only whole pairs are bulk-flushable
            raise RuntimeError('internal')
        m = ln >> 1
        if ni + m > nkeys or ni + m > nvals:
            raise ValueError('output too small')
        kk = array('q'); kk.extend(scratch[0::2])
        vv = array('q'); vv.extend(scratch[1::2])
        out_keys[ni:ni+m] = kk; out_vals[ni:ni+m] = vv
        ni += m
        scratch.clear()

    for chunk in chunks:
        if not chunk:
            continue
        if not pending and max(chunk) < 128:
            L = len(chunk); i = 0
            if not aligned:
                # carrying a key: byte 0 closes it; bulk that pair via scalar emit,
                # then handle the rest aligned
                if ni >= nkeys or ni >= nvals:
                    raise ValueError('output too small')
                # flush any scratch pairs first to keep ordering
                flush_scratch()
                out_keys[ni] = key; out_vals[ni] = chunk[0]; ni += 1
                aligned = 1; i = 1
            # bulk the aligned remainder through scratch
            rem = L - i
            if rem & 1:
                # even part into scratch, last byte becomes carried key
                end = L - 1
                scratch.extend(chunk[i:end])
                if len(scratch) >= SCRATCH:
                    flush_scratch()
                key = chunk[end]; aligned = 0
            else:
                scratch.extend(chunk[i:L])
                if len(scratch) >= SCRATCH:
                    flush_scratch()
            continue

        # multibyte chunk: drain any whole buffered pairs first (ordering).
        # Safe only when aligned (scratch then holds complete pairs).
        if aligned:
            flush_scratch()
        marks = chunk.translate(_MARK)
        L = len(chunk); i = 0
        while i < L:
            if not pending and marks[i] == 0:
                j = i
                while j < L and marks[j] == 0:
                    j += 1
                # single-byte run [i,j); route through the same logic as pure path
                run = chunk[i:j]
                rl = len(run); p = 0
                if not aligned:
                    out_keys[ni] = key; out_vals[ni] = run[0]; ni += 1
                    aligned = 1; p = 1
                rem = rl - p
                if rem & 1:
                    end = rl - 1
                    scratch.extend(run[p:end])
                    if len(scratch) >= SCRATCH:
                        flush_scratch()
                    key = run[end]; aligned = 0
                else:
                    scratch.extend(run[p:rl])
                    if len(scratch) >= SCRATCH:
                        flush_scratch()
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
                if aligned:
                    key = cur; aligned = 0
                else:
                    if ni >= nkeys or ni >= nvals: raise ValueError('output too small')
                    out_keys[ni] = key; out_vals[ni] = cur; ni += 1; aligned = 1
                cur = 0; shift = 0; nb = 0
                break
    if nb or shift: raise ValueError('truncated varint')
    if not aligned: raise ValueError('odd varint count')
    flush_scratch()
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

fuzz(dec_k)
print("dec_k fuzz passed")
