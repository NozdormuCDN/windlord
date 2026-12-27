//! Multi-ISA 64-word (`256B` / `2048-bit`) SACK bitmap kernels.

use crate::simd::platform::{SimdLevel, effective_simd_level, host_platform};

/// Maximum `u32` words in an SSCP SACK bitmap (`64 * 32 = 2048` bits).
pub const SACK_MAX_WORDS: usize = 64;

/// Copies `src` into `dst` while byte-swapping every `u32` lane.
///
/// # Panics
///
/// Panics if `dst.len() != src.len()`.
#[inline]
pub fn sack_bswap32_copy(dst: &mut [u32], src: &[u32]) {
    sack_bswap32_copy_with_level(dst, src, host_platform().simd_level);
}

/// Bulk 32-bit endian swap clamped to `requested` SIMD level.
///
/// # Panics
///
/// Panics if `dst.len() != src.len()`.
#[inline]
pub fn sack_bswap32_copy_with_level(dst: &mut [u32], src: &[u32], requested: SimdLevel) {
    assert_eq!(dst.len(), src.len(), "sack_bswap32_copy length mismatch");
    match effective_simd_level(requested) {
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx512Icelake | SimdLevel::Avx512Bw => {
            // SAFETY: effective_simd_level verified AVX-512BW.
            unsafe { bswap32_avx512(dst, src) }
        }
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx2 => {
            // SAFETY: effective_simd_level verified AVX2.
            unsafe { bswap32_avx2(dst, src) }
        }
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Sse42 => {
            // SAFETY: effective_simd_level verified SSE4.2 (implies SSSE3).
            unsafe { bswap32_sse42(dst, src) }
        }
        #[cfg(target_arch = "aarch64")]
        SimdLevel::Neon => {
            // SAFETY: effective_simd_level verified NEON.
            unsafe { bswap32_neon(dst, src) }
        }
        _ => {
            for (d, &s) in dst.iter_mut().zip(src.iter()) {
                *d = s.swap_bytes();
            }
        }
    }
}

/// Finds the highest set bit index in `[0, max_bits)` matching `bitmap_last_bit`.
#[inline]
pub fn sack_highest_bit(words: &[u32], max_bits: u32) -> Option<u32> {
    sack_highest_bit_with_level(words, max_bits, host_platform().simd_level)
}

/// Finds the highest set bit index clamped to `requested` SIMD level.
#[inline]
pub fn sack_highest_bit_with_level(
    words: &[u32],
    max_bits: u32,
    requested: SimdLevel,
) -> Option<u32> {
    if max_bits == 0 || words.is_empty() {
        return None;
    }
    let avail_bits = (words.len() as u32).saturating_mul(32);
    let nbits = max_bits.min(avail_bits);
    let last_word_idx = ((nbits - 1) >> 5) as usize;
    let tail_bits = nbits & 31;
    let mut top = words[last_word_idx];
    if tail_bits != 0 {
        top &= (1u32 << tail_bits) - 1;
    }
    if top != 0 {
        return Some(((last_word_idx as u32) << 5) + top.ilog2());
    }
    let prefix = &words[..last_word_idx];
    let nz_idx = match effective_simd_level(requested) {
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx2 | SimdLevel::Avx512Bw | SimdLevel::Avx512Icelake => {
            // SAFETY: effective_simd_level verified AVX2.
            unsafe { last_nonzero_word_avx2(prefix) }
        }
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Sse42 => {
            // SAFETY: effective_simd_level verified SSE4.2.
            unsafe { last_nonzero_word_sse42(prefix) }
        }
        _ => prefix.iter().rposition(|&w| w != 0),
    }?;
    Some(((nz_idx as u32) << 5) + prefix[nz_idx].ilog2())
}

/// Decodes `words` big-endian SACK words from `wire_be_bytes`, computes
/// `decoded & !already_acked`, writes `out_newly_acked`, and returns total newly set bits.
///
/// # Panics
///
/// Panics if `words > SACK_MAX_WORDS` or `wire_be_bytes.len() < words * 4`.
#[inline]
pub fn sack_diff_and_count(
    out_newly_acked: &mut [u32; SACK_MAX_WORDS],
    wire_be_bytes: &[u8],
    already_acked: &[u32; SACK_MAX_WORDS],
    words: usize,
) -> u32 {
    sack_diff_and_count_with_level(
        out_newly_acked,
        wire_be_bytes,
        already_acked,
        words,
        host_platform().simd_level,
    )
}

/// Decodes and diffs SACK words clamped to `requested` SIMD level.
///
/// # Panics
///
/// Panics if `words > SACK_MAX_WORDS` or `wire_be_bytes.len() < words * 4`.
#[inline]
pub fn sack_diff_and_count_with_level(
    out_newly_acked: &mut [u32; SACK_MAX_WORDS],
    wire_be_bytes: &[u8],
    already_acked: &[u32; SACK_MAX_WORDS],
    words: usize,
    requested: SimdLevel,
) -> u32 {
    assert!(words <= SACK_MAX_WORDS, "SACK word count exceeds 64");
    assert!(
        wire_be_bytes.len() >= words * 4,
        "SACK wire slice too short"
    );
    match effective_simd_level(requested) {
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx512Icelake => {
            // SAFETY: effective_simd_level verified AVX-512 IceLake (incl. VPOPCNTDQ).
            unsafe {
                sack_diff_avx512_icelake(out_newly_acked, wire_be_bytes, already_acked, words)
            }
        }
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx2 | SimdLevel::Avx512Bw => {
            // SAFETY: effective_simd_level verified AVX2 + POPCNT.
            unsafe { sack_diff_avx2(out_newly_acked, wire_be_bytes, already_acked, words) }
        }
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Sse42 => {
            // SAFETY: effective_simd_level verified SSE4.2 + POPCNT.
            unsafe { sack_diff_sse42(out_newly_acked, wire_be_bytes, already_acked, words) }
        }
        #[cfg(target_arch = "aarch64")]
        SimdLevel::Neon => {
            // SAFETY: effective_simd_level verified NEON.
            unsafe { sack_diff_neon(out_newly_acked, wire_be_bytes, already_acked, words) }
        }
        _ => sack_diff_scalar(out_newly_acked, wire_be_bytes, already_acked, words),
    }
}

#[inline]
fn sack_diff_scalar(
    out_newly_acked: &mut [u32; SACK_MAX_WORDS],
    wire_be_bytes: &[u8],
    already_acked: &[u32; SACK_MAX_WORDS],
    words: usize,
) -> u32 {
    let mut pop = 0u32;
    for i in 0..words {
        let base = i * 4;
        let w = u32::from_be_bytes([
            wire_be_bytes[base],
            wire_be_bytes[base + 1],
            wire_be_bytes[base + 2],
            wire_be_bytes[base + 3],
        ]);
        let diff = w & !already_acked[i];
        out_newly_acked[i] = diff;
        pop += diff.count_ones();
    }
    pop
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn bswap32_sse42(dst: &mut [u32], src: &[u32]) {
    use core::arch::x86_64::{
        __m128i, _mm_loadu_si128, _mm_set_epi8, _mm_shuffle_epi8, _mm_storeu_si128,
    };
    let shuf = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
    let mut i = 0;
    while i + 4 <= src.len() {
        // SAFETY: bounds checked and dst.len() == src.len().
        unsafe {
            let v = _mm_loadu_si128(src.as_ptr().add(i).cast::<__m128i>());
            let r = _mm_shuffle_epi8(v, shuf);
            _mm_storeu_si128(dst.as_mut_ptr().add(i).cast::<__m128i>(), r);
        }
        i += 4;
    }
    for j in i..src.len() {
        dst[j] = src[j].swap_bytes();
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn bswap32_avx2(dst: &mut [u32], src: &[u32]) {
    use core::arch::x86_64::{
        __m256i, _mm256_loadu_si256, _mm256_set_epi8, _mm256_shuffle_epi8, _mm256_storeu_si256,
    };
    let shuf = _mm256_set_epi8(
        12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15, 8, 9, 10, 11, 4, 5,
        6, 7, 0, 1, 2, 3,
    );
    let mut i = 0;
    while i + 8 <= src.len() {
        // SAFETY: bounds checked and dst.len() == src.len().
        unsafe {
            let v = _mm256_loadu_si256(src.as_ptr().add(i).cast::<__m256i>());
            let r = _mm256_shuffle_epi8(v, shuf);
            _mm256_storeu_si256(dst.as_mut_ptr().add(i).cast::<__m256i>(), r);
        }
        i += 8;
    }
    for j in i..src.len() {
        dst[j] = src[j].swap_bytes();
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
unsafe fn bswap32_avx512(dst: &mut [u32], src: &[u32]) {
    use core::arch::x86_64::{
        __m512i, _mm512_loadu_si512, _mm512_set_epi8, _mm512_shuffle_epi8, _mm512_storeu_si512,
    };
    let shuf = _mm512_set_epi8(
        12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15, 8, 9, 10, 11, 4, 5,
        6, 7, 0, 1, 2, 3, 12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15, 8,
        9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3,
    );
    let mut i = 0;
    while i + 16 <= src.len() {
        // SAFETY: bounds checked and dst.len() == src.len().
        unsafe {
            let v = _mm512_loadu_si512(src.as_ptr().add(i).cast::<__m512i>());
            let r = _mm512_shuffle_epi8(v, shuf);
            _mm512_storeu_si512(dst.as_mut_ptr().add(i).cast::<__m512i>(), r);
        }
        i += 16;
    }
    for j in i..src.len() {
        dst[j] = src[j].swap_bytes();
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn bswap32_neon(dst: &mut [u32], src: &[u32]) {
    use core::arch::aarch64::{vld1q_u8, vrev32q_u8, vst1q_u8};
    let mut i = 0;
    while i + 4 <= src.len() {
        // SAFETY: bounds checked and dst.len() == src.len().
        unsafe {
            let v = vld1q_u8(src.as_ptr().add(i).cast::<u8>());
            vst1q_u8(dst.as_mut_ptr().add(i).cast::<u8>(), vrev32q_u8(v));
        }
        i += 4;
    }
    for j in i..src.len() {
        dst[j] = src[j].swap_bytes();
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn last_nonzero_word_sse42(words: &[u32]) -> Option<usize> {
    use core::arch::x86_64::{
        __m128i, _mm_castsi128_ps, _mm_cmpeq_epi32, _mm_loadu_si128, _mm_movemask_ps,
        _mm_setzero_si128,
    };
    let zero = _mm_setzero_si128();
    let mut end = words.len();
    while end >= 4 {
        let base = end - 4;
        // SAFETY: base + 4 <= words.len().
        let mask = unsafe {
            let v = _mm_loadu_si128(words.as_ptr().add(base).cast::<__m128i>());
            let eq = _mm_cmpeq_epi32(v, zero);
            (!_mm_movemask_ps(_mm_castsi128_ps(eq))) & 0xF
        } as u32;
        if mask != 0 {
            let lane = 31 - mask.leading_zeros() as usize;
            return Some(base + lane);
        }
        end = base;
    }
    words[..end].iter().rposition(|&w| w != 0)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn last_nonzero_word_avx2(words: &[u32]) -> Option<usize> {
    use core::arch::x86_64::{
        __m256i, _mm256_castsi256_ps, _mm256_cmpeq_epi32, _mm256_loadu_si256, _mm256_movemask_ps,
        _mm256_setzero_si256,
    };
    let zero = _mm256_setzero_si256();
    let mut end = words.len();
    while end >= 8 {
        let base = end - 8;
        // SAFETY: base + 8 <= words.len().
        let mask = unsafe {
            let v = _mm256_loadu_si256(words.as_ptr().add(base).cast::<__m256i>());
            let eq = _mm256_cmpeq_epi32(v, zero);
            (!_mm256_movemask_ps(_mm256_castsi256_ps(eq))) & 0xFF
        } as u32;
        if mask != 0 {
            let lane = 31 - mask.leading_zeros() as usize;
            return Some(base + lane);
        }
        end = base;
    }
    words[..end].iter().rposition(|&w| w != 0)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2,popcnt")]
unsafe fn sack_diff_sse42(
    out_newly_acked: &mut [u32; SACK_MAX_WORDS],
    wire_be_bytes: &[u8],
    already_acked: &[u32; SACK_MAX_WORDS],
    words: usize,
) -> u32 {
    use core::arch::x86_64::{
        __m128i, _mm_andnot_si128, _mm_loadu_si128, _mm_set_epi8, _mm_shuffle_epi8,
        _mm_storeu_si128,
    };
    let shuf = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
    let mut pop = 0u32;
    let mut i = 0;
    while i + 4 <= words {
        let mut tmp = [0u32; 4];
        // SAFETY: i + 4 <= words <= 64 and wire_be_bytes.len() >= words * 4.
        unsafe {
            let raw = _mm_loadu_si128(wire_be_bytes.as_ptr().add(i * 4).cast::<__m128i>());
            let decoded = _mm_shuffle_epi8(raw, shuf);
            let acked = _mm_loadu_si128(already_acked.as_ptr().add(i).cast::<__m128i>());
            let diff = _mm_andnot_si128(acked, decoded);
            _mm_storeu_si128(out_newly_acked.as_mut_ptr().add(i).cast::<__m128i>(), diff);
            _mm_storeu_si128(tmp.as_mut_ptr().cast::<__m128i>(), diff);
        }
        pop +=
            tmp[0].count_ones() + tmp[1].count_ones() + tmp[2].count_ones() + tmp[3].count_ones();
        i += 4;
    }
    for j in i..words {
        let base = j * 4;
        let w = u32::from_be_bytes([
            wire_be_bytes[base],
            wire_be_bytes[base + 1],
            wire_be_bytes[base + 2],
            wire_be_bytes[base + 3],
        ]);
        let diff = w & !already_acked[j];
        out_newly_acked[j] = diff;
        pop += diff.count_ones();
    }
    pop
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,popcnt")]
unsafe fn sack_diff_avx2(
    out_newly_acked: &mut [u32; SACK_MAX_WORDS],
    wire_be_bytes: &[u8],
    already_acked: &[u32; SACK_MAX_WORDS],
    words: usize,
) -> u32 {
    use core::arch::x86_64::{
        __m256i, _mm256_andnot_si256, _mm256_loadu_si256, _mm256_set_epi8, _mm256_shuffle_epi8,
        _mm256_storeu_si256,
    };
    let shuf = _mm256_set_epi8(
        12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15, 8, 9, 10, 11, 4, 5,
        6, 7, 0, 1, 2, 3,
    );
    let mut pop = 0u32;
    let mut i = 0;
    while i + 8 <= words {
        let mut tmp = [0u64; 4];
        // SAFETY: i + 8 <= words <= 64 and wire_be_bytes.len() >= words * 4.
        unsafe {
            let raw = _mm256_loadu_si256(wire_be_bytes.as_ptr().add(i * 4).cast::<__m256i>());
            let decoded = _mm256_shuffle_epi8(raw, shuf);
            let acked = _mm256_loadu_si256(already_acked.as_ptr().add(i).cast::<__m256i>());
            let diff = _mm256_andnot_si256(acked, decoded);
            _mm256_storeu_si256(out_newly_acked.as_mut_ptr().add(i).cast::<__m256i>(), diff);
            _mm256_storeu_si256(tmp.as_mut_ptr().cast::<__m256i>(), diff);
        }
        pop +=
            tmp[0].count_ones() + tmp[1].count_ones() + tmp[2].count_ones() + tmp[3].count_ones();
        i += 8;
    }
    for j in i..words {
        let base = j * 4;
        let w = u32::from_be_bytes([
            wire_be_bytes[base],
            wire_be_bytes[base + 1],
            wire_be_bytes[base + 2],
            wire_be_bytes[base + 3],
        ]);
        let diff = w & !already_acked[j];
        out_newly_acked[j] = diff;
        pop += diff.count_ones();
    }
    pop
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512vpopcntdq,popcnt")]
unsafe fn sack_diff_avx512_icelake(
    out_newly_acked: &mut [u32; SACK_MAX_WORDS],
    wire_be_bytes: &[u8],
    already_acked: &[u32; SACK_MAX_WORDS],
    words: usize,
) -> u32 {
    use core::arch::x86_64::{
        __m512i, _mm512_andnot_si512, _mm512_loadu_si512, _mm512_popcnt_epi64,
        _mm512_reduce_add_epi64, _mm512_set_epi8, _mm512_shuffle_epi8, _mm512_storeu_si512,
    };
    let shuf = _mm512_set_epi8(
        12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15, 8, 9, 10, 11, 4, 5,
        6, 7, 0, 1, 2, 3, 12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15, 8,
        9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3,
    );
    let mut pop = 0u32;
    let mut i = 0;
    while i + 16 <= words {
        // SAFETY: i + 16 <= words <= 64 and wire_be_bytes.len() >= words * 4.
        unsafe {
            let raw = _mm512_loadu_si512(wire_be_bytes.as_ptr().add(i * 4).cast::<__m512i>());
            let decoded = _mm512_shuffle_epi8(raw, shuf);
            let acked = _mm512_loadu_si512(already_acked.as_ptr().add(i).cast::<__m512i>());
            let diff = _mm512_andnot_si512(acked, decoded);
            _mm512_storeu_si512(out_newly_acked.as_mut_ptr().add(i).cast::<__m512i>(), diff);
            pop += _mm512_reduce_add_epi64(_mm512_popcnt_epi64(diff)) as u32;
        }
        i += 16;
    }
    for j in i..words {
        let base = j * 4;
        let w = u32::from_be_bytes([
            wire_be_bytes[base],
            wire_be_bytes[base + 1],
            wire_be_bytes[base + 2],
            wire_be_bytes[base + 3],
        ]);
        let diff = w & !already_acked[j];
        out_newly_acked[j] = diff;
        pop += diff.count_ones();
    }
    pop
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn sack_diff_neon(
    out_newly_acked: &mut [u32; SACK_MAX_WORDS],
    wire_be_bytes: &[u8],
    already_acked: &[u32; SACK_MAX_WORDS],
    words: usize,
) -> u32 {
    use core::arch::aarch64::{
        vaddvq_u8, vbicq_u32, vcntq_u8, vld1q_u8, vld1q_u32, vreinterpretq_u8_u32,
        vreinterpretq_u32_u8, vrev32q_u8, vst1q_u32,
    };
    let mut pop = 0u32;
    let mut i = 0;
    while i + 4 <= words {
        // SAFETY: i + 4 <= words <= 64 and wire_be_bytes.len() >= words * 4.
        unsafe {
            let raw = vld1q_u8(wire_be_bytes.as_ptr().add(i * 4));
            let decoded = vreinterpretq_u32_u8(vrev32q_u8(raw));
            let acked = vld1q_u32(already_acked.as_ptr().add(i));
            let diff = vbicq_u32(decoded, acked);
            vst1q_u32(out_newly_acked.as_mut_ptr().add(i), diff);
            pop += u32::from(vaddvq_u8(vcntq_u8(vreinterpretq_u8_u32(diff))));
        }
        i += 4;
    }
    for j in i..words {
        let base = j * 4;
        let w = u32::from_be_bytes([
            wire_be_bytes[base],
            wire_be_bytes[base + 1],
            wire_be_bytes[base + 2],
            wire_be_bytes[base + 3],
        ]);
        let diff = w & !already_acked[j];
        out_newly_acked[j] = diff;
        pop += diff.count_ones();
    }
    pop
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar_highest_bit(words: &[u32], max_bits: u32) -> Option<u32> {
        if max_bits == 0 || words.is_empty() {
            return None;
        }
        let nbits = max_bits.min((words.len() as u32) * 32);
        (0..nbits)
            .rev()
            .find(|&bit| (words[(bit >> 5) as usize] & (1u32 << (bit & 31))) != 0)
    }

    #[test]
    fn sack_kernels_match_scalar_across_levels() {
        let mut s = 0x1234_5678_9ABC_DEF0u64;
        let mut next = || {
            s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) as u32
        };

        let mut src = [0u32; SACK_MAX_WORDS];
        let mut already = [0u32; SACK_MAX_WORDS];
        let mut wire = [0u8; SACK_MAX_WORDS * 4];
        for iter in 0..2000 {
            let words = 1 + (iter % SACK_MAX_WORDS);
            for i in 0..words {
                src[i] = if next().is_multiple_of(4) { next() } else { 0 };
                already[i] = next();
                wire[i * 4..(i + 1) * 4].copy_from_slice(&src[i].to_be_bytes());
            }
            let max_bits = 1 + (next() % ((words as u32) * 32));
            let expected_hi = scalar_highest_bit(&src[..words], max_bits);
            let mut expected_diff = [0u32; SACK_MAX_WORDS];
            let expected_pop =
                sack_diff_scalar(&mut expected_diff, &wire[..words * 4], &already, words);
            let mut expected_swap = [0u32; SACK_MAX_WORDS];
            for i in 0..words {
                expected_swap[i] = src[i].swap_bytes();
            }

            for level in [
                SimdLevel::Scalar,
                SimdLevel::Neon,
                SimdLevel::Sse42,
                SimdLevel::Avx2,
                SimdLevel::Avx512Bw,
                SimdLevel::Avx512Icelake,
            ] {
                assert_eq!(
                    sack_highest_bit_with_level(&src[..words], max_bits, level),
                    expected_hi
                );
                let mut diff = [0u32; SACK_MAX_WORDS];
                let pop = sack_diff_and_count_with_level(
                    &mut diff,
                    &wire[..words * 4],
                    &already,
                    words,
                    level,
                );
                assert_eq!(pop, expected_pop);
                assert_eq!(&diff[..words], &expected_diff[..words]);

                let mut swapped = [0u32; SACK_MAX_WORDS];
                sack_bswap32_copy_with_level(&mut swapped[..words], &src[..words], level);
                assert_eq!(&swapped[..words], &expected_swap[..words]);
            }
        }
    }
}
