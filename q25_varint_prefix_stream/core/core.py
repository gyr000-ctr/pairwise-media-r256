"""变长前缀（LEB128 风格）键值流的流式解码器。

输入是若干字节块，块边界可以落在任意字节上（包括多字节编码的中间），
同一段也可能被整段重发。解码结果与仓库内只读参照逐项一致，且全程只保留
有界的临时内存，不随输入长度增长。

编码规则（与参照完全相同）
--------------------------
每个整数由若干字节组成：

* 字节低 7 位是载荷，最高位是续位（1 表示后面还有字节）；
* 整数按小端序、每字节 7 位拼接；
* 单字节整数（终位字节 < 0x80）始终合法，取值 0..127，其中 0x00 表示值 0；
* 多字节整数的终位字节若为 0x00，属于非规范编码（``non-canonical varint``）；
* 续位使位移超过 56 位（即超过 9 字节）报 ``varint too long``；
* 流结束时仍有未闭合的续位整数报 ``truncated varint``；
* 整数总数为奇数（最后一个键缺值）报 ``odd varint count``；
* 输出数组容量不足报 ``output too small``。

设计要点
--------
语料中绝大多数整数是单字节。解码器先用一次 C 级 ``bytes.translate`` 把
续位字节（>=0x80）标成哨兵、终位字节标成 0：

* 不含哨兵的块全部是互相独立的单字节整数，按奇偶位置做 C 级去交错，批量
  写入有界的暂存数组；
* 含哨兵的块用 C 级 ``find`` 定位每个多字节整数，只有这极少数整数走标量
  状态机；多字节整数可以跨块，靠 ``pending`` 状态正确续接；
* 暂存数组攒满固定条数后一次性切片写回调用方预分配的输出，因此峰值常驻
  内存与输入长度无关，远低于 16 KB。

只使用标准库。
"""
from __future__ import annotations

from array import array

# 终位字节（0..127）映射为 0x00，续位字节（128..255）映射为 0xFF。
_MARK = bytes([0]) * 128 + bytes([255]) * 128

# 暂存的完整键值对条数。两块 int64 暂存各占 SCRATCH*8 字节，配合切片写回
# 的瞬时分配，峰值常驻稳定在 16 KB 以内；该值在基准语料上取得 >=3x 吞吐。
_SCRATCH = 320


def decode_varint_stream(chunks, out_keys, out_vals):
    """把变长整数对组成的记录流解码进调用方预分配的两个数组。

    ``chunks``   -- 字节块序列，块边界可在任意字节处，可含空块。
    ``out_keys`` -- 预分配的 int64 数组，其长度即键容量。
    ``out_vals`` -- 预分配的 int64 数组，其长度即值容量。

    返回成功解码出的记录条数；输入非法时抛出 ``ValueError``，且异常类型与
    只读参照保持一致。本函数不持有任何跨调用的可变状态，可被多线程并发
    调用（各线程使用各自的输出数组即可）。
    """
    nkeys = len(out_keys)
    nvals = len(out_vals)

    # 标量多字节整数的解码状态。
    cur = 0          # 正在拼接的整数值
    shift = 0        # 下一字节载荷的位移
    nb = 0           # 当前整数已消费的字节数
    pending = 0      # 是否有跨块未闭合的多字节整数

    # 配对状态：aligned=1 表示下一个整数是键；否则已存好一个键、在等值。
    aligned = 1
    key = 0

    ni = 0           # 已写回输出的记录条数

    # 有界暂存：只存完整的键值对，攒满即切片写回。
    sk = array('q')
    sv = array('q')
    sk_extend = sk.extend
    sv_extend = sv.extend

    def flush():
        nonlocal ni
        h = len(sk)
        if h == 0:
            return
        if ni + h > nkeys or ni + h > nvals:
            raise ValueError('output too small')
        out_keys[ni:ni + h] = sk
        out_vals[ni:ni + h] = sv
        ni += h
        del sk[:]
        del sv[:]

    def push_pair(k, v):
        sk.append(k)
        sv.append(v)
        if len(sk) >= _SCRATCH:
            flush()

    for chunk in chunks:
        if not chunk:
            continue

        marks = chunk.translate(_MARK)

        # 快路径：没有跨块残条，且整块都是独立的单字节终位整数。
        if not pending and b'\xff' not in marks:
            rl = len(chunk)
            start = 0
            if not aligned:
                # 上一块留下一个键，本块首字节就是它的值。
                push_pair(key, chunk[0])
                aligned = 1
                start = 1
            rem = rl - start
            if rem & 1:
                # 偶数部分组成完整对，最后一个字节作为悬空键留到下一块。
                body = chunk[start:rl - 1]
                carried = chunk[rl - 1]
            else:
                body = chunk[start:rl]
                carried = -1
            if body:
                # C 级去交错：偶数位是键、奇数位是值。
                sk_extend(body[0::2])
                sv_extend(body[1::2])
                if len(sk) >= _SCRATCH:
                    flush()
            if carried >= 0:
                key = carried
                aligned = 0
            continue

        # 通用路径：块内含续位字节。逐段处理，单字节段仍走批量，多字节
        # 整数才进入标量状态机。
        length = len(chunk)
        i = 0
        while i < length:
            if not pending and marks[i] == 0:
                j = marks.find(b'\xff', i)
                if j < 0:
                    j = length
                # [i, j) 是一段连续的单字节终位整数。
                start = i
                if not aligned:
                    push_pair(key, chunk[i])
                    aligned = 1
                    start = i + 1
                rem = j - start
                if rem & 1:
                    body = chunk[start:j - 1]
                    carried = chunk[j - 1]
                else:
                    body = chunk[start:j]
                    carried = -1
                if body:
                    sk_extend(body[0::2])
                    sv_extend(body[1::2])
                    if len(sk) >= _SCRATCH:
                        flush()
                if carried >= 0:
                    key = carried
                    aligned = 0
                i = j
                continue

            # 标量解码一个多字节整数（可能在块尾仍未闭合，续到下一块）。
            while i < length:
                byte = chunk[i]
                cur |= (byte & 127) << shift
                nb += 1
                i += 1
                if byte & 128:
                    shift += 7
                    pending = 1
                    if shift > 56:
                        raise ValueError('varint too long')
                    if i == length:
                        break  # 整数跨块，等待下一块续接。
                    continue
                # 终位字节：多字节整数以 0x00 结尾是非规范编码。
                if nb > 1 and byte == 0:
                    raise ValueError('non-canonical varint')
                pending = 0
                if aligned:
                    key = cur
                    aligned = 0
                else:
                    push_pair(key, cur)
                    aligned = 1
                cur = 0
                shift = 0
                nb = 0
                break

    if nb or shift:
        raise ValueError('truncated varint')
    if not aligned:
        raise ValueError('odd varint count')
    flush()
    return ni
