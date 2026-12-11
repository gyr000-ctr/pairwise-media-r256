//! 打印位打包统计的吞吐指标。
use std::time::Instant;

use q25_bitpack_bucket_stats::packed_bucket_stats;

fn pack(values: &[u64], width: u32) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut acc: u128 = 0;
    let mut bits: u32 = 0;
    for &v in values {
        acc |= (v as u128) << bits;
        bits += width;
        while bits >= 8 {
            out.push((acc & 0xFF) as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push((acc & 0xFF) as u8);
    }
    out
}

fn main() {
    let width = 13u32;
    let mask = 0x1FFF_u64;
    let n = 4_000_000u64;
    let values: Vec<u64> = (0..n)
        .map(|i| i.wrapping_mul(2654435761).wrapping_add(12345) & mask)
        .collect();
    let data = pack(&values, width);
    let edges = [0u64, 2048, 4096, 6144, 8191];
    let mut out = [0u64; 4];

    let start = Instant::now();
    let summary = packed_bucket_stats(&[&data], width, &edges, &mut out).expect("合法输入被拒绝");
    let elapsed = start.elapsed();

    println!("bytes        : {}", data.len());
    println!("fields       : {}", summary.fields);
    println!("outside      : {}", summary.outside);
    println!("counts       : {:?}", out);
    println!("seconds      : {:.6}", elapsed.as_secs_f64());
    println!(
        "fields/sec   : {:.0}",
        summary.fields as f64 / elapsed.as_secs_f64().max(1e-9)
    );
}
