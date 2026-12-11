import sys
TASK = '/home/gyr/feedback/uid82237/q25_varint_prefix_stream'
sys.path.insert(0, TASK)
import time, re
from array import array
import cases
from _oracle import load
oracle = load()

# regex matching a canonical varint:
#  - 1 byte terminal: [\x00-\x7f]
#  - multi byte: 1..8 continuations then a NONZERO terminal (terminal 0 is
#    non-canonical when length>1)
# multi = continuation 1..9? length max is 9 bytes (8 cont + terminal)
VARINT_RE = re.compile(rb'[\x80-\xff]{1,8}[\x01-\x7f]|[\x00-\x7f]')

def decode_int(mb):
    cur = 0; shift = 0
    for b in mb:
        cur |= (b & 127) << shift
        shift += 7
    return cur

# precompute values for short multi-byte sequences? benchmark generic first
def dec_regex(chunks, out_keys, out_vals):
    ni = 0
    nkeys = len(out_keys); nvals = len(out_vals)
    expect_key = True
    key = 0
    pending = b''  # bytes carried across chunks (a possibly partial varint)
    for chunk in chunks:
        data = pending + chunk if pending else chunk
        pos = 0
        for m in VARINT_RE.finditer(data):
            if m.start() != pos:
                # unmatched bytes: either a partial (continuation at tail) ->
                # will be carried, or genuinely illegal (too long / bad terminal)
                gap = data[pos:m.start()]
                if m.start() == len(data) and all(b >= 128 for b in gap):
                    break  # tail continuation run -> carry
                raise ValueError('malformed')
            val = decode_int(m.group())
            if expect_key:
                key = val; expect_key = False
            else:
                if ni >= nkeys or ni >= nvals:
                    raise ValueError('output too small')
                out_keys[ni] = key; out_vals[ni] = val; ni += 1
                expect_key = True
            pos = m.end()
        pending = data[pos:]
        # length guard: carried run must be able to finish within 9 bytes
        if len(pending) > 9:
            raise ValueError('varint too long')
    if pending:
        raise ValueError('truncated varint')
    if not expect_key:
        raise ValueError('odd varint count')
    return ni

spec = cases.BENCH
chunks, count = cases.build(spec['seed'], spec['count'], spec['chunk'], spec['small'])
cap = count+4

# correctness vs oracle
ok=array('q',[0])*cap; ov=array('q',[0])*cap
n1=oracle.decode_varint_stream(chunks,ok,ov)
k2=array('q',[0])*cap; v2=array('q',[0])*cap
try:
    n2=dec_regex(chunks,k2,v2)
    print("regex n:", n2, "match:", n1==n2 and ok[:n1]==k2[:n2] and ov[:n1]==v2[:n2])
except Exception as e:
    print("regex error:", type(e).__name__, e)

# timing
def bench(fn, reps=5):
    best=1e9
    for _ in range(reps):
        a=array('q',[0])*cap; b=array('q',[0])*cap
        t=time.perf_counter(); fn(chunks,a,b); dt=time.perf_counter()-t
        best=min(best,dt)
    return best
tr=bench(dec_regex)
to=bench(oracle.decode_varint_stream)
print("regex: %.4fs rec/s %.0f" % (tr,count/tr))
print("oracle: %.4fs rec/s %.0f" % (to,count/to))
print("speedup: %.2fx" % (to/tr))
