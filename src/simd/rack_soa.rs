//! Vectorized RFC 8985 RACK window scanner over contiguous SoA arrays.

use crate::simd::platform::{SimdLevel, effective_simd_level, host_platform};

/// Segment is currently counted in `flight`.
pub const RACK_FLAG_IN_FLIGHT: u8 = 1 << 0;
/// Segment has been retransmitted at least once.
pub const RACK_FLAG_RETRANSMITTED: u8 = 1 << 1;

/// Input parameters for [`rack_scan_slice`] in wrap-safe unsigned relative coordinates.
#[derive(Clone, Copy, Debug)]
pub struct RackScanParams {
    /// Highest ACKed or SACKed end sequence relative to `snd_una`.
    pub fack_rel: u32,
    /// `RACK.xmit_ts` relative to window timestamp epoch.
    pub rack_xmit_rel: u32,
    /// `RACK.end_seq` relative to `snd_una`.
    pub rack_end_rel: u32,
    /// Current time relative to window timestamp epoch.
    pub now_rel: u32,
    /// `RACK.rtt` sample in ticks.
    pub rack_rtt: u32,
    /// Reordering window for non-retransmitted segments.
    pub reo_wnd_normal: u32,
    /// Reordering window for retransmitted segments.
    pub reo_wnd_rtx: u32,
    /// Probe timeout fallback for retransmitted segments sent after `RACK.xmit_ts`.
    pub pto: u32,
    /// `Some(3 * mss)` when `!rack_reord` (enables instant 3-seg loss detection).
    pub fast_3dup_bytes: Option<u32>,
}

/// Scans a contiguous SoA slice of send-window segments and marks expired gaps in `out_expired_mask`.
///
/// Returns `(expired_count, min_remaining_ticks)` (`min_remaining_ticks == 0` when none pending).
///
/// # Panics
///
/// Panics if slice lengths differ or `out_expired_mask` has fewer bits than `rel_end_seq.len()`.
#[inline]
pub fn rack_scan_slice(
    rel_end_seq: &[u32],
    tx_ts_rel: &[u32],
    flags: &[u8],
    params: RackScanParams,
    out_expired_mask: &mut [u64],
) -> (u32, u32) {
    rack_scan_slice_with_level(
        rel_end_seq,
        tx_ts_rel,
        flags,
        params,
        out_expired_mask,
        host_platform().simd_level,
    )
}

/// Scans a contiguous SoA send-window slice clamped to `requested` SIMD level.
///
/// # Panics
///
/// Panics if slice lengths differ or `out_expired_mask` has fewer bits than `rel_end_seq.len()`.
#[inline]
pub fn rack_scan_slice_with_level(
    rel_end_seq: &[u32],
    tx_ts_rel: &[u32],
    flags: &[u8],
    params: RackScanParams,
    out_expired_mask: &mut [u64],
    requested: SimdLevel,
) -> (u32, u32) {
    let n = rel_end_seq.len();
    assert_eq!(tx_ts_rel.len(), n, "rack_scan_slice tx_ts len mismatch");
    assert_eq!(flags.len(), n, "rack_scan_slice flags len mismatch");
    let needed_words = n.div_ceil(64);
    assert!(
        out_expired_mask.len() >= needed_words,
        "rack_scan_slice mask too small"
    );
    out_expired_mask[..needed_words].fill(0);
    if n == 0 {
        return (0, 0);
    }

    match effective_simd_level(requested) {
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx2 | SimdLevel::Avx512Bw | SimdLevel::Avx512Icelake => {
            // SAFETY: effective_simd_level verified AVX2.
            unsafe { rack_scan_avx2(rel_end_seq, tx_ts_rel, flags, params, out_expired_mask) }
        }
        _ => rack_scan_scalar(rel_end_seq, tx_ts_rel, flags, params, out_expired_mask, 0),
    }
}

#[inline]
fn eval_one(end_rel: u32, tx_rel: u32, flg: u8, p: RackScanParams) -> (bool, u32) {
    if (flg & RACK_FLAG_IN_FLIGHT) == 0 || end_rel > p.fack_rel {
        return (false, u32::MAX);
    }
    let is_rtx = (flg & RACK_FLAG_RETRANSMITTED) != 0;
    let rack_after =
        p.rack_xmit_rel > tx_rel || (p.rack_xmit_rel == tx_rel && p.rack_end_rel > end_rel);
    let expire = if rack_after {
        let reo = if is_rtx {
            p.reo_wnd_rtx
        } else if let Some(thresh) = p.fast_3dup_bytes {
            if p.fack_rel.saturating_sub(end_rel) >= thresh {
                0
            } else {
                p.reo_wnd_normal
            }
        } else {
            p.reo_wnd_normal
        };
        u64::from(tx_rel) + u64::from(p.rack_rtt) + u64::from(reo)
    } else if is_rtx {
        u64::from(tx_rel) + u64::from(p.pto)
    } else {
        return (false, u32::MAX);
    };

    let now = u64::from(p.now_rel);
    if now >= expire {
        (true, u32::MAX)
    } else {
        let rem = (expire - now).min(u64::from(u32::MAX)) as u32;
        (false, rem)
    }
}

#[inline]
fn rack_scan_scalar(
    rel_end_seq: &[u32],
    tx_ts_rel: &[u32],
    flags: &[u8],
    p: RackScanParams,
    out_expired_mask: &mut [u64],
    start: usize,
) -> (u32, u32) {
    let mut expired = 0u32;
    let mut min_rem = u32::MAX;
    for i in start..rel_end_seq.len() {
        let (is_exp, rem) = eval_one(rel_end_seq[i], tx_ts_rel[i], flags[i], p);
        if is_exp {
            out_expired_mask[i >> 6] |= 1u64 << (i & 63);
            expired += 1;
        } else if rem < min_rem {
            min_rem = rem;
        }
    }
    (expired, if min_rem == u32::MAX { 0 } else { min_rem })
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn rack_scan_avx2(
    rel_end_seq: &[u32],
    tx_ts_rel: &[u32],
    flags: &[u8],
    p: RackScanParams,
    out_expired_mask: &mut [u64],
) -> (u32, u32) {
    use core::arch::x86_64::{
        __m256i, _mm_loadl_epi64, _mm256_add_epi32, _mm256_and_si256, _mm256_andnot_si256,
        _mm256_blendv_epi8, _mm256_castsi256_ps, _mm256_cmpeq_epi32, _mm256_cmpgt_epi32,
        _mm256_cvtepu8_epi32, _mm256_loadu_si256, _mm256_min_epu32, _mm256_movemask_ps,
        _mm256_or_si256, _mm256_set1_epi32, _mm256_storeu_si256, _mm256_sub_epi32,
        _mm256_xor_si256,
    };

    // Fast-path SIMD for unsigned values in [0, 2^31) where XOR 0x8000_0000 gives unsigned cmpgt.
    let sign = _mm256_set1_epi32(i32::MIN);
    let fack_v = _mm256_set1_epi32((p.fack_rel ^ 0x8000_0000) as i32);
    let rxmit_v = _mm256_set1_epi32((p.rack_xmit_rel ^ 0x8000_0000) as i32);
    let rend_v = _mm256_set1_epi32((p.rack_end_rel ^ 0x8000_0000) as i32);
    let in_flight_bit = _mm256_set1_epi32(i32::from(RACK_FLAG_IN_FLIGHT));
    let rtx_bit = _mm256_set1_epi32(i32::from(RACK_FLAG_RETRANSMITTED));
    let zero = _mm256_set1_epi32(0);
    let rack_rtt_v = _mm256_set1_epi32(p.rack_rtt as i32);
    let reo_norm_v = _mm256_set1_epi32(p.reo_wnd_normal as i32);
    let reo_rtx_v = _mm256_set1_epi32(p.reo_wnd_rtx as i32);
    let pto_v = _mm256_set1_epi32(p.pto as i32);
    let max_u32_v = _mm256_set1_epi32(-1);
    let now_v = _mm256_set1_epi32((p.now_rel ^ 0x8000_0000) as i32);
    let now_raw = _mm256_set1_epi32(p.now_rel as i32);

    // Ensure no u32 wrap on tx_rel + rack_rtt + max(reo) / pto before SIMD compare.
    let max_delay = p
        .rack_rtt
        .saturating_add(p.reo_wnd_normal.max(p.reo_wnd_rtx))
        .max(p.pto);
    let mut expired = 0u32;
    let mut min_vec = max_u32_v;
    let mut i = 0usize;
    let n = rel_end_seq.len();

    while i + 8 <= n {
        // SAFETY: i + 8 <= n.
        unsafe {
            let end_raw = _mm256_loadu_si256(rel_end_seq.as_ptr().add(i).cast::<__m256i>());
            let tx_raw = _mm256_loadu_si256(tx_ts_rel.as_ptr().add(i).cast::<__m256i>());
            let flg_bytes = _mm_loadl_epi64(flags.as_ptr().add(i).cast());
            let flg_v = _mm256_cvtepu8_epi32(flg_bytes);

            // Check overflow risk across lanes via scalar fallback for rare extreme timestamps.
            let mut tx_arr = [0u32; 8];
            _mm256_storeu_si256(tx_arr.as_mut_ptr().cast::<__m256i>(), tx_raw);
            let max_tx = tx_arr[0]
                .max(tx_arr[1])
                .max(tx_arr[2])
                .max(tx_arr[3])
                .max(tx_arr[4])
                .max(tx_arr[5])
                .max(tx_arr[6])
                .max(tx_arr[7]);
            if max_tx.checked_add(max_delay).is_none() || p.fast_3dup_bytes.is_some() {
                let mut block_min = u32::MAX;
                for j in i..(i + 8) {
                    let (is_exp, rem) = eval_one(rel_end_seq[j], tx_ts_rel[j], flags[j], p);
                    if is_exp {
                        out_expired_mask[j >> 6] |= 1u64 << (j & 63);
                        expired += 1;
                    } else if rem < block_min {
                        block_min = rem;
                    }
                }
                min_vec = _mm256_min_epu32(min_vec, _mm256_set1_epi32(block_min as i32));
                i += 8;
                continue;
            }

            let is_inf = _mm256_cmpeq_epi32(_mm256_and_si256(flg_v, in_flight_bit), in_flight_bit);
            let is_rtx = _mm256_cmpeq_epi32(_mm256_and_si256(flg_v, rtx_bit), rtx_bit);
            let end_s = _mm256_xor_si256(end_raw, sign);
            let tx_s = _mm256_xor_si256(tx_raw, sign);

            let end_gt_fack = _mm256_cmpgt_epi32(end_s, fack_v);
            let cand = _mm256_andnot_si256(end_gt_fack, is_inf);

            let tx_lt_rx = _mm256_cmpgt_epi32(rxmit_v, tx_s);
            let tx_eq_rx = _mm256_cmpeq_epi32(rxmit_v, tx_s);
            let end_lt_re = _mm256_cmpgt_epi32(rend_v, end_s);
            let rack_after = _mm256_or_si256(tx_lt_rx, _mm256_and_si256(tx_eq_rx, end_lt_re));
            let active_eval = _mm256_and_si256(cand, _mm256_or_si256(rack_after, is_rtx));

            let reo_v = _mm256_blendv_epi8(reo_norm_v, reo_rtx_v, is_rtx);
            let exp_rack = _mm256_add_epi32(tx_raw, _mm256_add_epi32(rack_rtt_v, reo_v));
            let exp_pto = _mm256_add_epi32(tx_raw, pto_v);
            let exp_v = _mm256_blendv_epi8(exp_pto, exp_rack, rack_after);
            let exp_s = _mm256_xor_si256(exp_v, sign);

            let exp_gt_now = _mm256_cmpgt_epi32(exp_s, now_v);
            let is_expired = _mm256_andnot_si256(exp_gt_now, active_eval);
            let is_pending = _mm256_and_si256(exp_gt_now, active_eval);

            let mask = _mm256_movemask_ps(_mm256_castsi256_ps(is_expired)) as u32;
            if mask != 0 {
                out_expired_mask[i >> 6] |= u64::from(mask) << (i & 63);
                expired += mask.count_ones();
            }

            let rem_v = _mm256_blendv_epi8(max_u32_v, _mm256_sub_epi32(exp_v, now_raw), is_pending);
            // Keep lanes aligned; blend with zero unused.
            let _ = zero;
            min_vec = _mm256_min_epu32(min_vec, rem_v);
        }
        i += 8;
    }

    let mut min_arr = [u32::MAX; 8];
    // SAFETY: stack buffer of 32 bytes.
    unsafe { _mm256_storeu_si256(min_arr.as_mut_ptr().cast::<__m256i>(), min_vec) };
    let mut min_rem = min_arr.into_iter().min().unwrap_or(u32::MAX);

    for j in i..n {
        let (is_exp, rem) = eval_one(rel_end_seq[j], tx_ts_rel[j], flags[j], p);
        if is_exp {
            out_expired_mask[j >> 6] |= 1u64 << (j & 63);
            expired += 1;
        } else if rem < min_rem {
            min_rem = rem;
        }
    }

    (expired, if min_rem == u32::MAX { 0 } else { min_rem })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rack_scan_matches_scalar_with_and_without_fast_3dup() {
        let mut s = 0xCAFE_BABE_1234_5678u64;
        let mut next = || {
            s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) as u32
        };

        for n in [0usize, 1, 7, 8, 9, 63, 64, 65, 256] {
            let mut ends = [0u32; 256];
            let mut txs = [0u32; 256];
            let mut flgs = [0u8; 256];
            for i in 0..n {
                ends[i] = ((i as u32) + 1) * 1250;
                txs[i] = next() % 100_000;
                flgs[i] = (next() & 3) as u8;
            }
            for fast in [None, Some(3750)] {
                let p = RackScanParams {
                    fack_rel: 200 * 1250,
                    rack_xmit_rel: 50_000,
                    rack_end_rel: 190 * 1250,
                    now_rel: 62_000,
                    rack_rtt: 15_000,
                    reo_wnd_normal: 4_000,
                    reo_wnd_rtx: 6_000,
                    pto: 25_000,
                    fast_3dup_bytes: fast,
                };
                let mut ref_mask = [0u64; 4];
                let ref_res = rack_scan_slice_with_level(
                    &ends[..n],
                    &txs[..n],
                    &flgs[..n],
                    p,
                    &mut ref_mask,
                    SimdLevel::Scalar,
                );
                for level in [
                    SimdLevel::Neon,
                    SimdLevel::Sse42,
                    SimdLevel::Avx2,
                    SimdLevel::Avx512Bw,
                    SimdLevel::Avx512Icelake,
                ] {
                    let mut mask = [0u64; 4];
                    let res = rack_scan_slice_with_level(
                        &ends[..n],
                        &txs[..n],
                        &flgs[..n],
                        p,
                        &mut mask,
                        level,
                    );
                    assert_eq!(res, ref_res, "n={n} fast={fast:?} level={level:?}");
                    assert_eq!(mask, ref_mask, "n={n} fast={fast:?} level={level:?}");
                }
            }
        }
    }
}
