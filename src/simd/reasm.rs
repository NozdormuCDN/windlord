//! SIMD interval scanner for the 64-slot L1-resident out-of-order receive assembler.

use crate::simd::platform::{SimdLevel, effective_simd_level, host_platform};

/// Result of scanning a sorted `rcv_nxt`-rebased interval array for `[seg_start, seg_end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReasmScanResult {
    /// Sorted index where `seg_start` should be inserted (first slot with `starts[i] >= seg_start`).
    pub insert_idx: usize,
    /// `true` when an existing slot already covers `[seg_start, seg_end)` completely.
    pub covered: bool,
    /// `true` when inserting this segment opens a new hole relative to the preceding slot.
    pub new_hole: bool,
}

/// Scans up to 64 sorted `[starts[i], ends[i])` intervals relative to `rcv_nxt`.
#[inline]
pub fn reasm_scan_intervals64(
    starts: &[u32; 64],
    ends: &[u32; 64],
    len: usize,
    seg_start: u32,
    seg_end: u32,
) -> ReasmScanResult {
    reasm_scan_intervals64_with_level(
        starts,
        ends,
        len,
        seg_start,
        seg_end,
        host_platform().simd_level,
    )
}

/// Scans sorted intervals clamped to `requested` SIMD level.
#[inline]
pub fn reasm_scan_intervals64_with_level(
    starts: &[u32; 64],
    ends: &[u32; 64],
    len: usize,
    seg_start: u32,
    seg_end: u32,
    requested: SimdLevel,
) -> ReasmScanResult {
    let n = len.min(64);
    if n == 0 {
        return ReasmScanResult {
            insert_idx: 0,
            covered: false,
            new_hole: true,
        };
    }

    let insert_idx = match effective_simd_level(requested) {
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx2 | SimdLevel::Avx512Bw | SimdLevel::Avx512Icelake => {
            // SAFETY: effective_simd_level verified AVX2.
            unsafe { lower_bound_avx2(starts, n, seg_start) }
        }
        _ => lower_bound_scalar(starts, n, seg_start),
    };

    let mut covered = false;
    let mut new_hole = true;
    if insert_idx < n && starts[insert_idx] == seg_start {
        if ends[insert_idx] >= seg_end {
            covered = true;
        }
        new_hole = false;
    } else if insert_idx > 0 {
        let prev_end = ends[insert_idx - 1];
        if prev_end > seg_start && prev_end >= seg_end {
            covered = true;
        }
        if prev_end == seg_start {
            new_hole = false;
        }
    }

    ReasmScanResult {
        insert_idx,
        covered,
        new_hole,
    }
}

#[inline]
fn lower_bound_scalar(starts: &[u32; 64], n: usize, target: u32) -> usize {
    for (i, &s) in starts[..n].iter().enumerate() {
        if s >= target {
            return i;
        }
    }
    n
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn lower_bound_avx2(starts: &[u32; 64], n: usize, target: u32) -> usize {
    use core::arch::x86_64::{
        __m256i, _mm256_castsi256_ps, _mm256_cmpgt_epi32, _mm256_loadu_si256, _mm256_movemask_ps,
        _mm256_set1_epi32, _mm256_xor_si256,
    };
    let sign = _mm256_set1_epi32(i32::MIN);
    let tgt_s = _mm256_set1_epi32((target ^ 0x8000_0000) as i32);
    let mut i = 0usize;
    while i < n {
        // SAFETY: starts has 64 full u32 elements (256 bytes); reads stay in bounds even when n % 8 != 0.
        let mask = unsafe {
            let v = _mm256_loadu_si256(starts.as_ptr().add(i).cast::<__m256i>());
            let v_s = _mm256_xor_si256(v, sign);
            let lt = _mm256_cmpgt_epi32(tgt_s, v_s);
            (!_mm256_movemask_ps(_mm256_castsi256_ps(lt))) & 0xFF
        } as u32;
        if mask != 0 {
            let idx = i + mask.trailing_zeros() as usize;
            return idx.min(n);
        }
        i += 8;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasm_scan_matches_scalar_across_levels() {
        let mut starts = [0u32; 64];
        let mut ends = [0u32; 64];
        let count = 37usize;
        let mut off = 1250u32;
        for i in 0..count {
            starts[i] = off;
            ends[i] = off + 1250;
            off += if i % 3 == 0 { 2500 } else { 1250 };
        }
        for probe in (0..(off + 2500)).step_by(625) {
            let ref_res = reasm_scan_intervals64_with_level(
                &starts,
                &ends,
                count,
                probe,
                probe + 1250,
                SimdLevel::Scalar,
            );
            for level in [
                SimdLevel::Neon,
                SimdLevel::Sse42,
                SimdLevel::Avx2,
                SimdLevel::Avx512Bw,
                SimdLevel::Avx512Icelake,
            ] {
                assert_eq!(
                    reasm_scan_intervals64_with_level(
                        &starts,
                        &ends,
                        count,
                        probe,
                        probe + 1250,
                        level
                    ),
                    ref_res
                );
            }
        }
    }
}
