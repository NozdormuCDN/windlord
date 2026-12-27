//! Multi-ISA widening dot-product accumulator for `SSCP-PROB` Form B batch moments.

use crate::simd::platform::{SimdLevel, effective_simd_level, host_platform};

/// Accumulated exact integer moments over a batch of `(f_tilde, r_tilde, r0_tilde)` samples.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MomentDelta {
    /// `∑ f_tilde`.
    pub sum_f: u64,
    /// `∑ r_tilde`.
    pub sum_r: u64,
    /// `∑ r0_tilde`.
    pub sum_r0: u64,
    /// `∑ f_tilde²`.
    pub sum_f2: u64,
    /// `∑ r_tilde²`.
    pub sum_r2: u64,
    /// `∑ f_tilde * r_tilde`.
    pub sum_fr: u64,
}

/// Computes Form B integer moment deltas using the host's best available SIMD level.
///
/// # Panics
///
/// Panics if slice lengths differ.
#[inline]
pub fn accumulate_moments(f_tilde: &[u32], r_tilde: &[u32], r0_tilde: &[u32]) -> MomentDelta {
    accumulate_moments_with_level(f_tilde, r_tilde, r0_tilde, host_platform().simd_level)
}

/// Computes Form B integer moment deltas clamped to `requested` SIMD level.
///
/// # Panics
///
/// Panics if slice lengths differ.
#[inline]
pub fn accumulate_moments_with_level(
    f_tilde: &[u32],
    r_tilde: &[u32],
    r0_tilde: &[u32],
    requested: SimdLevel,
) -> MomentDelta {
    let n = f_tilde.len();
    assert_eq!(r_tilde.len(), n, "r_tilde len mismatch");
    assert_eq!(r0_tilde.len(), n, "r0_tilde len mismatch");
    match effective_simd_level(requested) {
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx2 | SimdLevel::Avx512Bw | SimdLevel::Avx512Icelake => {
            // SAFETY: effective_simd_level verified AVX2.
            unsafe { accumulate_avx2(f_tilde, r_tilde, r0_tilde) }
        }
        #[cfg(target_arch = "aarch64")]
        SimdLevel::Neon => {
            // SAFETY: effective_simd_level verified NEON.
            unsafe { accumulate_neon(f_tilde, r_tilde, r0_tilde) }
        }
        _ => accumulate_scalar(f_tilde, r_tilde, r0_tilde, MomentDelta::default(), 0),
    }
}

#[inline]
fn accumulate_scalar(
    f_tilde: &[u32],
    r_tilde: &[u32],
    r0_tilde: &[u32],
    mut d: MomentDelta,
    start: usize,
) -> MomentDelta {
    for i in start..f_tilde.len() {
        let f = u64::from(f_tilde[i]);
        let r = u64::from(r_tilde[i]);
        let r0 = u64::from(r0_tilde[i]);
        d.sum_f = d.sum_f.wrapping_add(f);
        d.sum_r = d.sum_r.wrapping_add(r);
        d.sum_r0 = d.sum_r0.wrapping_add(r0);
        d.sum_f2 = d.sum_f2.wrapping_add(f * f);
        d.sum_r2 = d.sum_r2.wrapping_add(r * r);
        d.sum_fr = d.sum_fr.wrapping_add(f * r);
    }
    d
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn accumulate_avx2(f_tilde: &[u32], r_tilde: &[u32], r0_tilde: &[u32]) -> MomentDelta {
    use core::arch::x86_64::{
        __m256i, _mm256_add_epi64, _mm256_loadu_si256, _mm256_mul_epu32, _mm256_setzero_si256,
        _mm256_srli_epi64, _mm256_storeu_si256,
    };
    let z = _mm256_setzero_si256();
    let (mut sf, mut sr, mut sr0) = (z, z, z);
    let (mut sf2, mut sr2, mut sfr) = (z, z, z);
    let mut i = 0usize;
    while i + 8 <= f_tilde.len() {
        // SAFETY: i + 8 <= len for all three slices.
        unsafe {
            let fv = _mm256_loadu_si256(f_tilde.as_ptr().add(i).cast::<__m256i>());
            let rv = _mm256_loadu_si256(r_tilde.as_ptr().add(i).cast::<__m256i>());
            let r0v = _mm256_loadu_si256(r0_tilde.as_ptr().add(i).cast::<__m256i>());

            let f_hi = _mm256_srli_epi64(fv, 32);
            let r_hi = _mm256_srli_epi64(rv, 32);
            let r0_hi = _mm256_srli_epi64(r0v, 32);
            let mask32 = _mm256_srli_epi64(_mm256_setzero_si256(), 32);
            let _ = mask32;

            // Zero-extend even lanes with (v << 32) >> 32.
            let f_lo = _mm256_srli_epi64(core::arch::x86_64::_mm256_slli_epi64(fv, 32), 32);
            let r_lo = _mm256_srli_epi64(core::arch::x86_64::_mm256_slli_epi64(rv, 32), 32);
            let r0_lo = _mm256_srli_epi64(core::arch::x86_64::_mm256_slli_epi64(r0v, 32), 32);

            sf = _mm256_add_epi64(sf, _mm256_add_epi64(f_lo, f_hi));
            sr = _mm256_add_epi64(sr, _mm256_add_epi64(r_lo, r_hi));
            sr0 = _mm256_add_epi64(sr0, _mm256_add_epi64(r0_lo, r0_hi));

            sf2 = _mm256_add_epi64(
                sf2,
                _mm256_add_epi64(_mm256_mul_epu32(fv, fv), _mm256_mul_epu32(f_hi, f_hi)),
            );
            sr2 = _mm256_add_epi64(
                sr2,
                _mm256_add_epi64(_mm256_mul_epu32(rv, rv), _mm256_mul_epu32(r_hi, r_hi)),
            );
            sfr = _mm256_add_epi64(
                sfr,
                _mm256_add_epi64(_mm256_mul_epu32(fv, rv), _mm256_mul_epu32(f_hi, r_hi)),
            );
        }
        i += 8;
    }

    let hsum = |v: __m256i| -> u64 {
        let mut arr = [0u64; 4];
        // SAFETY: stack buffer of 32 bytes.
        unsafe { _mm256_storeu_si256(arr.as_mut_ptr().cast::<__m256i>(), v) };
        arr[0]
            .wrapping_add(arr[1])
            .wrapping_add(arr[2])
            .wrapping_add(arr[3])
    };

    let d = MomentDelta {
        sum_f: hsum(sf),
        sum_r: hsum(sr),
        sum_r0: hsum(sr0),
        sum_f2: hsum(sf2),
        sum_r2: hsum(sr2),
        sum_fr: hsum(sfr),
    };
    accumulate_scalar(f_tilde, r_tilde, r0_tilde, d, i)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn accumulate_neon(f_tilde: &[u32], r_tilde: &[u32], r0_tilde: &[u32]) -> MomentDelta {
    use core::arch::aarch64::{
        vaddq_u64, vaddvq_u64, vdupq_n_u64, vget_high_u32, vget_low_u32, vld1q_u32, vmull_u32,
        vpaddlq_u32,
    };
    let (mut sf, mut sr, mut sr0) = (vdupq_n_u64(0), vdupq_n_u64(0), vdupq_n_u64(0));
    let (mut sf2, mut sr2, mut sfr) = (vdupq_n_u64(0), vdupq_n_u64(0), vdupq_n_u64(0));
    let mut i = 0usize;
    while i + 4 <= f_tilde.len() {
        // SAFETY: i + 4 <= len for all three slices.
        unsafe {
            let fv = vld1q_u32(f_tilde.as_ptr().add(i));
            let rv = vld1q_u32(r_tilde.as_ptr().add(i));
            let r0v = vld1q_u32(r0_tilde.as_ptr().add(i));
            sf = vaddq_u64(sf, vpaddlq_u32(fv));
            sr = vaddq_u64(sr, vpaddlq_u32(rv));
            sr0 = vaddq_u64(sr0, vpaddlq_u32(r0v));

            let (flo, fhi) = (vget_low_u32(fv), vget_high_u32(fv));
            let (rlo, rhi) = (vget_low_u32(rv), vget_high_u32(rv));
            sf2 = vaddq_u64(sf2, vaddq_u64(vmull_u32(flo, flo), vmull_u32(fhi, fhi)));
            sr2 = vaddq_u64(sr2, vaddq_u64(vmull_u32(rlo, rlo), vmull_u32(rhi, rhi)));
            sfr = vaddq_u64(sfr, vaddq_u64(vmull_u32(flo, rlo), vmull_u32(fhi, rhi)));
        }
        i += 4;
    }
    let d = MomentDelta {
        sum_f: vaddvq_u64(sf),
        sum_r: vaddvq_u64(sr),
        sum_r0: vaddvq_u64(sr0),
        sum_f2: vaddvq_u64(sf2),
        sum_r2: vaddvq_u64(sr2),
        sum_fr: vaddvq_u64(sfr),
    };
    accumulate_scalar(f_tilde, r_tilde, r0_tilde, d, i)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moment_batch_matches_scalar_across_levels() {
        let mut s = 0xDEAD_BEEF_F00D_CAFEu64;
        let mut next = || {
            s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) as u32
        };
        let mut f = [0u32; 257];
        let mut r = [0u32; 257];
        let mut r0 = [0u32; 257];
        for n in [0usize, 1, 3, 4, 7, 8, 9, 31, 64, 127, 257] {
            for i in 0..n {
                f[i] = next() & ((1 << 20) - 1);
                r[i] = next() & ((1 << 20) - 1);
                r0[i] = next() & ((1 << 20) - 1);
            }
            let expected =
                accumulate_moments_with_level(&f[..n], &r[..n], &r0[..n], SimdLevel::Scalar);
            for level in [
                SimdLevel::Neon,
                SimdLevel::Sse42,
                SimdLevel::Avx2,
                SimdLevel::Avx512Bw,
                SimdLevel::Avx512Icelake,
            ] {
                assert_eq!(
                    accumulate_moments_with_level(&f[..n], &r[..n], &r0[..n], level),
                    expected
                );
            }
        }
    }
}
