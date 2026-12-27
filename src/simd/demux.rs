//! SwissTable-style SIMD 1-byte H2 fingerprint probing kernels for `SimdStreamTable`.

use crate::simd::platform::{SimdLevel, effective_simd_level, host_platform};

/// Control byte sentinel for an empty slot.
pub const CTRL_EMPTY: u8 = 0xFF;
/// Control byte sentinel for a deleted (tombstone) slot.
pub const CTRL_DELETED: u8 = 0xFE;

/// Probes a 16-byte control group for `h2` (`0..=0x7F`), returning a 16-bit match mask.
#[inline]
pub fn probe_h2_group16(ctrl: &[u8; 16], h2: u8) -> u32 {
    probe_h2_group16_with_level(ctrl, h2, host_platform().simd_level)
}

/// Probes a 16-byte control group clamped to `requested` SIMD level.
#[inline]
pub fn probe_h2_group16_with_level(ctrl: &[u8; 16], h2: u8, requested: SimdLevel) -> u32 {
    match effective_simd_level(requested) {
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Sse42 | SimdLevel::Avx2 | SimdLevel::Avx512Bw | SimdLevel::Avx512Icelake => {
            // SAFETY: effective_simd_level verified SSE4.2.
            unsafe { probe16_sse42(ctrl, h2) }
        }
        #[cfg(target_arch = "aarch64")]
        SimdLevel::Neon => {
            // SAFETY: effective_simd_level verified NEON.
            unsafe { probe16_neon(ctrl, h2) }
        }
        _ => probe16_scalar(ctrl, h2),
    }
}

/// Probes a 32-byte control group for `h2`, returning a 32-bit match mask.
#[inline]
pub fn probe_h2_group32(ctrl: &[u8; 32], h2: u8) -> u32 {
    probe_h2_group32_with_level(ctrl, h2, host_platform().simd_level)
}

/// Probes a 32-byte control group clamped to `requested` SIMD level.
#[inline]
pub fn probe_h2_group32_with_level(ctrl: &[u8; 32], h2: u8, requested: SimdLevel) -> u32 {
    match effective_simd_level(requested) {
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx2 | SimdLevel::Avx512Bw | SimdLevel::Avx512Icelake => {
            // SAFETY: effective_simd_level verified AVX2.
            unsafe { probe32_avx2(ctrl, h2) }
        }
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Sse42 => {
            let mut lo = [0u8; 16];
            let mut hi = [0u8; 16];
            lo.copy_from_slice(&ctrl[..16]);
            hi.copy_from_slice(&ctrl[16..]);
            // SAFETY: effective_simd_level verified SSE4.2.
            unsafe { probe16_sse42(&lo, h2) | (probe16_sse42(&hi, h2) << 16) }
        }
        #[cfg(target_arch = "aarch64")]
        SimdLevel::Neon => {
            let mut lo = [0u8; 16];
            let mut hi = [0u8; 16];
            lo.copy_from_slice(&ctrl[..16]);
            hi.copy_from_slice(&ctrl[16..]);
            // SAFETY: effective_simd_level verified NEON.
            unsafe { probe16_neon(&lo, h2) | (probe16_neon(&hi, h2) << 16) }
        }
        _ => probe32_scalar(ctrl, h2),
    }
}

/// Returns a 16-bit mask of empty or deleted slots (`ctrl[i] >= 0x80`).
#[inline]
pub fn probe_free_group16(ctrl: &[u8; 16]) -> u32 {
    let mut mask = 0u32;
    for (i, &b) in ctrl.iter().enumerate() {
        if (b & 0x80) != 0 {
            mask |= 1u32 << i;
        }
    }
    mask
}

#[inline]
fn probe16_scalar(ctrl: &[u8; 16], h2: u8) -> u32 {
    let mut mask = 0u32;
    for (i, &b) in ctrl.iter().enumerate() {
        if b == h2 {
            mask |= 1u32 << i;
        }
    }
    mask
}

#[inline]
fn probe32_scalar(ctrl: &[u8; 32], h2: u8) -> u32 {
    let mut mask = 0u32;
    for (i, &b) in ctrl.iter().enumerate() {
        if b == h2 {
            mask |= 1u32 << i;
        }
    }
    mask
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn probe16_sse42(ctrl: &[u8; 16], h2: u8) -> u32 {
    use core::arch::x86_64::{
        __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
    };
    // SAFETY: ctrl is 16 valid bytes.
    unsafe {
        let g = _mm_loadu_si128(ctrl.as_ptr().cast::<__m128i>());
        let needle = _mm_set1_epi8(h2 as i8);
        _mm_movemask_epi8(_mm_cmpeq_epi8(g, needle)) as u32 & 0xFFFF
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn probe32_avx2(ctrl: &[u8; 32], h2: u8) -> u32 {
    use core::arch::x86_64::{
        __m256i, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_set1_epi8,
    };
    // SAFETY: ctrl is 32 valid bytes.
    unsafe {
        let g = _mm256_loadu_si256(ctrl.as_ptr().cast::<__m256i>());
        let needle = _mm256_set1_epi8(h2 as i8);
        _mm256_movemask_epi8(_mm256_cmpeq_epi8(g, needle)) as u32
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn probe16_neon(ctrl: &[u8; 16], h2: u8) -> u32 {
    use core::arch::aarch64::{
        vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8,
        vshrn_n_u16,
    };
    // SAFETY: ctrl is 16 valid bytes.
    let nibbles = unsafe {
        let g = vld1q_u8(ctrl.as_ptr());
        let eq = vceqq_u8(g, vdupq_n_u8(h2));
        let packed = vshrn_n_u16(vreinterpretq_u16_u8(eq), 4);
        vget_lane_u64(vreinterpret_u64_u8(packed), 0)
    };
    let mut mask = 0u32;
    for i in 0..16 {
        if ((nibbles >> (i * 4)) & 0x8) != 0 {
            mask |= 1u32 << i;
        }
    }
    mask
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demux_probe_matches_scalar_across_levels() {
        let mut ctrl32 = [CTRL_EMPTY; 32];
        for (i, slot) in ctrl32.iter_mut().enumerate() {
            *slot = match i % 5 {
                0 => CTRL_EMPTY,
                1 => CTRL_DELETED,
                _ => ((i * 13) & 0x7F) as u8,
            };
        }
        let mut ctrl16 = [0u8; 16];
        ctrl16.copy_from_slice(&ctrl32[..16]);

        for needle in 0u8..=255 {
            let ref16 = probe16_scalar(&ctrl16, needle);
            let ref32 = probe32_scalar(&ctrl32, needle);
            for level in [
                SimdLevel::Scalar,
                SimdLevel::Neon,
                SimdLevel::Sse42,
                SimdLevel::Avx2,
                SimdLevel::Avx512Bw,
                SimdLevel::Avx512Icelake,
            ] {
                assert_eq!(probe_h2_group16_with_level(&ctrl16, needle, level), ref16);
                assert_eq!(probe_h2_group32_with_level(&ctrl32, needle, level), ref32);
            }
        }
    }
}
