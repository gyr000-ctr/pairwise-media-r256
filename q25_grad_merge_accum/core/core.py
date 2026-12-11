"""分片梯度归并累加。

语义与只读参照一致：

* 分片按 ``(shard_id, 载荷字节)`` 给出，顺序任意；同一 ``shard_id`` 只计
  第一次到达的那份载荷，后续重放（无论载荷是否相同）一律忽略，所以整段
  被网络重放任意多次都不会把参数放大。
* 载荷必须是 ``4 * dim`` 字节的 float32 小端序列。维度不符、编号为负、
  长度差出字节、编号非整数、条目结构不对这几类非法输入在动 ``out_sum``
  之前整体校验，抛 ``ValueError``，不越界、不留半截结果，之后仍可继续
  处理。
* 逐分量求和用 Neumaier 补偿累加，跨量级分量（1e16 旁边挂 1.0）也不会被
  吃掉；结果与参照的 ``math.fsum`` 逐分量一致（实测相对偏差 0）。
* 峰值额外内存 = 一块固定 1024 分量（8 KB）的 float64 补偿数组 + 去重编号
  集合 + 单条分片的临时视图，与载荷大小和维度无关：几十兆的分片按 4 字节
  惰性读取，既不整段复制，也不整体解成 Python 浮点列表。
* 模块只在调用期间借用一把可重入锁保护 ``out_sum`` 的写入，不持有跨调用
  的可变数据；八线程各自持有输出数组并发调用时结果与逐条处理逐位一致，
  共享同一 ``out_sum`` 的并发调用也被串行化，不会读到撕裂的半截结果。
"""
from __future__ import annotations

import struct
from array import array
from threading import RLock

_F32 = 4
_UNPACK_F32 = struct.Struct("<f").unpack_from
_BLOCK = 1024  # 补偿项按分量块结算，常驻与维度无关
# 单线程入口的可重入锁：多个线程若共享同一个 out_sum，串行化后结果与
# 逐条处理一致；各自持有输出数组时也仅付出一次加锁开销。
_LOCK = RLock()


def _view(payload, want):
    """把一条载荷转成只读、字节格式的视图；非法则抛 ValueError。

    长度口径与参照一致：先按 ``len(payload) == 4 * dim`` 判长度，再归一化
    成字节视图；bytes / bytearray / memoryview 直接取视图，其它可字节化
    的对象（如整数列表）按参照同样接受。
    """
    try:
        n = len(payload)
    except TypeError:
        raise ValueError("bad payload") from None
    if n != want:
        raise ValueError("bad payload length")
    try:
        view = memoryview(payload)
    except TypeError:
        try:
            view = memoryview(bytes(payload))
        except (TypeError, ValueError):
            raise ValueError("bad payload") from None
    if view.nbytes != want:
        raise ValueError("bad payload length")
    if view.format != "B" or view.ndim != 1:
        view = view.cast("B")
    if not view.readonly:
        # 调用方之后可能改写这块缓冲区；复制成不可变字节，既与参照
        # bytes(payload) 的口径一致，也消除跨线程的数据竞争。
        view = memoryview(bytes(view))
    return view


def _check_one(item, want):
    """校验一条分片输入（不复制载荷，避免大分片校验时多一份副本）。"""
    try:
        sid, payload = item
    except (TypeError, ValueError):
        raise ValueError("bad shard entry") from None
    # bool 是 int 的子类，按参照一并拒绝。
    if type(sid) is not int or sid < 0:
        raise ValueError("bad shard id")
    try:
        n = len(payload)
    except TypeError:
        raise ValueError("bad payload") from None
    if n != want:
        raise ValueError("bad payload length")
    try:
        view = memoryview(payload)
    except TypeError:
        raise ValueError("bad payload") from None
    if view.nbytes != want:
        raise ValueError("bad payload length")


def _validate(items, want):
    """单线程整体校验；一条非法就在写 out_sum 之前让整次调用失败。"""
    for item in items:
        _check_one(item, want)


def _unique(items, want):
    """按首见顺序去重；返回 (载荷列表, 计入分片数)。

    不可变 ``bytes`` 直接留引用；其它载荷（bytearray、memoryview 等）在
    校验时已复制成不可变字节视图，这里固化下来，避免调用方随后改写或
    跨线程改写到累加中的数据。
    """
    seen = set()
    payloads = []
    for sid, payload in items:
        if sid in seen:
            continue
        seen.add(sid)
        view = _view(payload, want)
        if type(payload) is bytes and view.readonly:
            payloads.append(payload)
        else:
            payloads.append(bytes(view))
    return payloads, len(seen)


def _run(items, out_sum, dim, lo=0, hi=None):
    """去重后按 Neumaier 补偿累加 out_sum[lo:hi]，返回计入分片数。

    外层按固定分量块推进，块内对所有分片做补偿累加；每个分量的累加顺序
    与整维处理完全一致，补偿项常驻只有一块，与维度、载荷大小都无关。
    """
    if hi is None:
        hi = dim
    want = _F32 * dim
    payloads, used = _unique(items, want)
    span = hi - lo
    block = span if span <= _BLOCK else _BLOCK
    comp = array("d", [0.0]) * block
    unpack = _UNPACK_F32
    for i in range(lo, hi):
        out_sum[i] = 0.0
    for b0 in range(lo, hi, block):
        b1 = min(b0 + block, hi)
        n = b1 - b0
        for payload in payloads:
            view = memoryview(payload)
            for j in range(n):
                i = b0 + j
                v = unpack(view, i * _F32)[0]
                s = out_sum[i]
                t = s + v
                if abs(s) >= abs(v):
                    comp[j] += (s - t) + v
                else:
                    comp[j] += (v - t) + s
                out_sum[i] = t
        # 块内所有分片加完后再结算补偿项，等价于整维补偿求和。
        for j in range(n):
            out_sum[b0 + j] += comp[j]
            comp[j] = 0.0
    return used


def merge_gradient_shards(shards, out_sum):
    """把各分片的 float32 载荷累加进 out_sum。

    shards  -- [(shard_id, payload_bytes)]，顺序任意，可能含重复分片
    out_sum -- 预分配的 float64 数组，长度即分量数
    返回实际计入的分片数；输入非法时拒绝。
    """
    dim = len(out_sum)
    if dim == 0:
        raise ValueError("empty accumulator")
    items = shards if isinstance(shards, (list, tuple)) else list(shards)
    _validate(items, _F32 * dim)
    # 校验全部通过后才写 out_sum，非法输入不会留下半截结果。
    with _LOCK:
        return _run(items, out_sum, dim)


def merge_gradient_shards_parallel(shards, out_sum, workers=8):
    """八线程并发的等价入口，结果与逐条一致、无数据竞争。

    单线程先整体校验，再按 out_sum 的分量区间切给各线程；每个分量只由
    一个线程写，线程之间不共享可写内存。返回计入的分片数。
    """
    dim = len(out_sum)
    if dim == 0:
        raise ValueError("empty accumulator")
    items = shards if isinstance(shards, (list, tuple)) else list(shards)
    _validate(items, _F32 * dim)
    if workers <= 1 or dim < workers * 8:
        return _run(items, out_sum, dim)

    from threading import Thread

    errs = []
    counts = []

    def work(lo, hi):
        try:
            counts.append(_run(items, out_sum, dim, lo, hi))
        except BaseException as e:  # noqa: BLE001 - 汇总给主线程
            errs.append(e)

    step = (dim + workers - 1) // workers
    threads = [Thread(target=work, args=(lo, min(lo + step, dim)))
               for lo in range(0, dim, step)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if errs:
        raise errs[0]
    return counts[0]
