//! 性质测试：分块不变性、与逐位慢解一致的计数、非法输入拒绝、零堆分配、吞吐下限。
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::time::Instant;

use q25_bitpack_bucket_stats::packed_bucket_stats;

struct Counting;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static COUNT: Cell<u64> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ARMED.try_with(|a| a.get()).unwrap_or(false) {
            let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        }
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if ARMED.try_with(|a| a.get()).unwrap_or(false) {
            let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        }
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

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

fn naive(data: &[u8], width: u32, edges: &[u64], out: &mut [u64]) -> (u64, u64) {
    let w = width as usize;
    let buckets = out.len();
    let n = (data.len() * 8) / w;
    let mut fields = 0u64;
    let mut outside = 0u64;
    for k in 0..n {
        let mut v = 0u64;
        for bit in 0..w {
            let pos = k * w + bit;
            let byte = data[pos / 8];
            let b = ((byte >> (pos % 8)) & 1) as u64;
            v |= b << bit;
        }
        fields += 1;
        if v < edges[0] || v > edges[buckets] {
            outside += 1;
            continue;
        }
        let mut idx = buckets - 1;
        for j in 0..buckets {
            if v >= edges[j] && (v < edges[j + 1] || j + 1 == buckets) {
                idx = j;
                break;
            }
        }
        out[idx] += 1;
    }
    (fields, outside)
}

fn split_at(data: &[u8], seed: u64, limit: usize) -> Vec<&[u8]> {
    let mut chunks = Vec::new();
    let mut state = seed | 1;
    let mut i = 0;
    while i < data.len() {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let step = ((state >> 33) as usize % limit) + 1;
        let end = (i + step).min(data.len());
        chunks.push(&data[i..end]);
        i = end;
    }
    if chunks.is_empty() {
        chunks.push(&data[0..0]);
    }
    chunks
}

fn edges_for(mask: u64) -> Vec<u64> {
    let mut e = vec![0u64, mask / 3, (2 * mask) / 3, mask];
    e.sort();
    e.dedup();
    if e.len() < 2 {
        e = vec![0, mask];
    }
    e
}

#[test]
fn chunk_boundaries_do_not_change_counts() {
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for &width in &[1u32, 2, 3, 5, 8, 9, 13, 17, 24, 32] {
        let mask: u64 = if width == 32 {
            0xFFFF_FFFF
        } else {
            (1u64 << width) - 1
        };
        let mut values = Vec::new();
        for _ in 0..4000u64 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            values.push((state >> 11) & mask);
        }
        let data = pack(&values, width);
        let edges = edges_for(mask);
        let buckets = edges.len() - 1;
        let mut want = vec![0u64; buckets];
        let expect = naive(&data, width, &edges, &mut want);

        for limit in [1usize, 3, 17, 128, data.len().max(1)] {
            let chunks = split_at(&data, state ^ (limit as u64), limit);
            let mut got = vec![0u64; buckets];
            let summary = packed_bucket_stats(&chunks, width, &edges, &mut got)
                .expect("合法输入被拒绝");
            assert_eq!((summary.fields, summary.outside), expect, "width={} limit={}", width, limit);
            assert_eq!(got, want, "width={} limit={} 逐桶计数不一致", width, limit);
        }
    }
}

#[test]
fn rejects_bad_input_and_stays_usable() {
    let data = pack(&[1u64, 2, 3, 4, 5, 6, 7, 8], 13);
    let edges = [0u64, 100, 8000];
    let mut out = [0u64; 2];
    assert!(packed_bucket_stats(&[&data], 0, &edges, &mut out).is_err());
    assert!(packed_bucket_stats(&[&data], 33, &edges, &mut out).is_err());
    assert!(packed_bucket_stats(&[&data], 13, &[0u64, 100, 100], &mut out).is_err());
    assert!(packed_bucket_stats(&[&data], 13, &[0u64, 100], &mut out).is_err());
    assert!(packed_bucket_stats(&[&data], 13, &[0u64, 8000, 100], &mut out).is_err());
    let mut three = [0u64; 3];
    assert!(packed_bucket_stats(&[&data], 13, &edges, &mut three).is_err());
    assert!(packed_bucket_stats(&[&data[..1]], 13, &edges, &mut out).is_err());
    let ok = packed_bucket_stats(&[&data], 13, &edges, &mut out).expect("拒绝之后入口不可用");
    assert_eq!(ok.fields, 8);
}

#[test]
fn call_allocates_nothing_on_heap() {
    let values: Vec<u64> = (0..4096u64).map(|i| (i * 37) & 0x1FFF).collect();
    let data = pack(&values, 13);
    let edges = [0u64, 2048, 4096, 8191];
    let mut out = [0u64; 3];
    let tail = &data[13..];
    COUNT.with(|c| c.set(0));
    ARMED.with(|a| a.set(true));
    let result = packed_bucket_stats(&[&data, tail], 13, &edges, &mut out);
    ARMED.with(|a| a.set(false));
    let allocs = COUNT.with(|c| c.get());
    assert!(result.is_ok(), "合法输入被拒绝");
    assert_eq!(allocs, 0, "调用期间发生 {} 次堆分配", allocs);
}

#[test]
fn throughput_meets_floor() {
    let n = 400_000u64;
    let mask = 0x1FFF_u64;
    let values: Vec<u64> = (0..n).map(|i| i.wrapping_mul(2654435761) & mask).collect();
    let data = pack(&values, 13);
    let edges = [0u64, 2048, 4096, 6144, 8191];
    let mut out = [0u64; 4];
    let start = Instant::now();
    let summary = packed_bucket_stats(&[&data], 13, &edges, &mut out).expect("合法输入被拒绝");
    let elapsed = start.elapsed();
    let rate = summary.fields as f64 / elapsed.as_secs_f64().max(1e-9);
    assert_eq!(summary.fields, n);
    assert!(rate >= 2.0e7, "吞吐仅 {:.3e} 字段/秒", rate);
}
