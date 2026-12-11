//! 位打包字段流的桶统计。
//!
//! 输入是若干字节块，按给定顺序首尾相接构成一条连续的、低位在前的位流；
//! 每 `width` 位是一个字段。字段可以跨任意块边界，块之间不引入任何填充。
//! 实现只持有一个 `u64` 位累加器与若干标量，逐字节拉动流，因此单次调用
//! 不申请堆内存，额外常驻也不随输入规模增长。

/// 一次统计的汇总结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// 成功解出的字段个数。
    pub fields: u64,
    /// 落在所有桶之外的字段个数。
    pub outside: u64,
}

/// 输入不被接受。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackError;

/// 统计位宽为 `width` 的字段流落入 `edges` 所划定各桶的个数。
///
/// * `chunks` —— 字节块序列，块边界可落在任意字节处
/// * `width`  —— 每字段位数
/// * `edges`  —— 桶边界，严格升序，长度为桶数加一
/// * `out`    —— 计数输出，长度即桶数
///
/// 分桶规则：值 `v` 落在 `[edges[j], edges[j + 1])` 时计入桶 `j`，
/// 最后一个桶为闭区间 `[edges[B - 1], edges[B]]`；`v < edges[0]`
/// 或 `v > edges[B]` 的字段计入 `outside`，不进入任何桶。
/// 流尾不足 `width` 位的残位忽略，不构成字段；完全空的输入视为零个字段。
pub fn packed_bucket_stats(
    chunks: &[&[u8]],
    width: u32,
    edges: &[u64],
    out: &mut [u64],
) -> Result<Summary, PackError> {
    // ---- 入口校验：任何一条不满足都返回错误，且不留下副作用 ----
    if width == 0 || width > 32 {
        return Err(PackError);
    }
    if out.is_empty() {
        return Err(PackError);
    }
    if edges.len() != out.len() + 1 {
        return Err(PackError);
    }
    for i in 1..edges.len() {
        if edges[i] <= edges[i - 1] {
            return Err(PackError);
        }
    }

    let total_bytes: u128 = chunks.iter().map(|c| c.len() as u128).sum();
    let total_bits = total_bytes * 8;
    // 有数据却凑不满一个字段：畸形，拒绝。空输入是合法的零字段输入。
    if total_bits != 0 && total_bits < width as u128 {
        return Err(PackError);
    }
    if total_bits == 0 {
        return Ok(Summary {
            fields: 0,
            outside: 0,
        });
    }

    let buckets = out.len();
    let lo_edge = edges[0];
    let hi_edge = edges[buckets];
    let mask: u64 = (1u64 << width) - 1;
    let w = width;

    // ---- 单遍流式解析 ----
    // `acc` 的低 `have` 位是尚未消费的位流；`have < width` 恒成立（循环内除外）。
    let mut acc: u64 = 0;
    let mut have: u32 = 0;
    let mut fields: u64 = 0;
    let mut outside: u64 = 0;

    for chunk in chunks {
        for &byte in *chunk {
            acc |= (byte as u64) << have;
            have += 8;
            while have >= w {
                let v = acc & mask;
                acc >>= w;
                have -= w;
                fields += 1;
                if v < lo_edge || v > hi_edge {
                    outside += 1;
                } else {
                    out[bucket_index(v, edges, buckets)] += 1;
                }
            }
        }
    }

    Ok(Summary { fields, outside })
}

/// 值已通过越界检查（`edges[0] <= v <= edges[buckets]`），返回其桶下标。
///
/// 取满足 `edges[j] <= v` 的最大 `j`；当 `v == edges[buckets]`（最高边界）
/// 时该下标会落到 `buckets`，夹回最后一个桶，保证末端闭区间语义。
#[inline(always)]
fn bucket_index(v: u64, edges: &[u64], buckets: usize) -> usize {
    if buckets == 1 {
        return 0;
    }
    // 在 edges[1..=buckets] 中找第一个 > v 的下标 lo；`edges[0] <= v` 已成立。
    let mut lo = 1usize;
    let mut hi = buckets + 1;
    while lo < hi {
        let mid = (lo + hi) >> 1;
        if edges[mid] <= v {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let idx = lo - 1;
    if idx >= buckets {
        buckets - 1
    } else {
        idx
    }
}
