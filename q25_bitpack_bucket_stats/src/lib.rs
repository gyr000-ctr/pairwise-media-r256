//! 位打包字段流的桶统计（待实现）。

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
pub fn packed_bucket_stats(
    chunks: &[&[u8]],
    width: u32,
    edges: &[u64],
    out: &mut [u64],
) -> Result<Summary, PackError> {
    let _ = (chunks, width, edges, out);
    todo!()
}
