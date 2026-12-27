//! Multi-ISA RFC 1071 one's-complement checksum and fused copy-and-checksum kernels.
//!
//! Bit-for-bit identical to `SSCP/lib/include/in_cksum.h`: sums raw native-endian
//! 16-bit words (`u16::from_ne_bytes`), folds carries, and returns `!sum as u16`
//! (stored directly as native-endian bytes in the packet checksum field).

use crate::simd::platform::{SimdLevel, effective_simd_level, host_platform};

#[inline]
fn fold_u64_to_u16(mut sum: u64) -> u16 {
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    !(sum as u16)
}

#[inline]
fn checksum_tail_scalar(data: &[u8], mut sum: u64) -> u64 {
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u64::from(u16::from_ne_bytes([c[0], c[1]]));
    }
    if let [last] = rem {
        sum += u64::from(u16::from_ne_bytes([*last, 0]));
    }
    sum
}

/// Computes the RFC 1071 checksum using the host's best available SIMD level.
#[inline]
pub fn checksum_rfc1071(data: &[u8]) -> u16 {
    checksum_rfc1071_with_level(data, host_platform().simd_level)
}

/// Computes the RFC 1071 checksum clamped to `requested` SIMD level.
#[inline]
pub fn checksum_rfc1071_with_level(data: &[u8], requested: SimdLevel) -> u16 {
    match effective_simd_level(requested) {
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx512Icelake | SimdLevel::Avx512Bw => {
            // SAFETY: effective_simd_level verified AVX-512F/BW/VL.
            unsafe { checksum_avx512(data) }
        }
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx2 => {
            // SAFETY: effective_simd_level verified AVX2.
            unsafe { checksum_avx2(data) }
        }
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Sse42 => {
            // SAFETY: effective_simd_level verified SSE4.2.
            unsafe { checksum_sse42(data) }
        }
        #[cfg(target_arch = "aarch64")]
        SimdLevel::Neon => {
            // SAFETY: effective_simd_level verified NEON.
            unsafe { checksum_neon(data) }
        }
        _ => fold_u64_to_u16(checksum_tail_scalar(data, 0)),
    }
}

/// Copies `src` into `dst` (must have equal length) while computing `checksum_rfc1071(src)`.
///
/// # Panics
///
/// Panics if `dst.len() != src.len()`.
#[inline]
pub fn copy_and_checksum(dst: &mut [u8], src: &[u8]) -> u16 {
    copy_and_checksum_with_level(dst, src, host_platform().simd_level)
}

/// Fused copy + RFC 1071 checksum clamped to `requested` SIMD level.
///
/// # Panics
///
/// Panics if `dst.len() != src.len()`.
#[inline]
pub fn copy_and_checksum_with_level(dst: &mut [u8], src: &[u8], requested: SimdLevel) -> u16 {
    assert_eq!(dst.len(), src.len(), "copy_and_checksum length mismatch");
    match effective_simd_level(requested) {
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx512Icelake | SimdLevel::Avx512Bw => {
            // SAFETY: effective_simd_level verified AVX-512F/BW/VL.
            unsafe { copy_and_checksum_avx512(dst, src) }
        }
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Avx2 => {
            // SAFETY: effective_simd_level verified AVX2.
            unsafe { copy_and_checksum_avx2(dst, src) }
        }
        #[cfg(target_arch = "x86_64")]
        SimdLevel::Sse42 => {
            // SAFETY: effective_simd_level verified SSE4.2.
            unsafe { copy_and_checksum_sse42(dst, src) }
        }
        #[cfg(target_arch = "aarch64")]
        SimdLevel::Neon => {
            // SAFETY: effective_simd_level verified NEON.
            unsafe { copy_and_checksum_neon(dst, src) }
        }
        _ => {
            dst.copy_from_slice(src);
            fold_u64_to_u16(checksum_tail_scalar(src, 0))
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn checksum_sse42(data: &[u8]) -> u16 {
    use core::arch::x86_64::{
        __m128i, _mm_add_epi64, _mm_and_si128, _mm_loadu_si128, _mm_set1_epi32, _mm_setzero_si128,
        _mm_srli_epi32, _mm_storeu_si128, _mm_unpackhi_epi32, _mm_unpacklo_epi32,
    };
    let mask = _mm_set1_epi32(0x0000_FFFF);
    let zero = _mm_setzero_si128();
    let mut acc0 = zero;
    let mut acc1 = zero;
    let mut ptr = data.as_ptr();
    let mut rem = data.len();

    while rem >= 64 {
        // SAFETY: rem >= 64 ensures 4 valid unaligned 16-byte loads.
        unsafe {
            let v0 = _mm_loadu_si128(ptr.cast::<__m128i>());
            let v1 = _mm_loadu_si128(ptr.add(16).cast::<__m128i>());
            let v2 = _mm_loadu_si128(ptr.add(32).cast::<__m128i>());
            let v3 = _mm_loadu_si128(ptr.add(48).cast::<__m128i>());
            let s0 = _mm_add_epi64(
                _mm_unpacklo_epi32(_mm_and_si128(v0, mask), zero),
                _mm_unpackhi_epi32(_mm_and_si128(v0, mask), zero),
            );
            let s1 = _mm_add_epi64(
                _mm_unpacklo_epi32(_mm_srli_epi32(v0, 16), zero),
                _mm_unpackhi_epi32(_mm_srli_epi32(v0, 16), zero),
            );
            let s2 = _mm_add_epi64(
                _mm_unpacklo_epi32(_mm_and_si128(v1, mask), zero),
                _mm_unpackhi_epi32(_mm_and_si128(v1, mask), zero),
            );
            let s3 = _mm_add_epi64(
                _mm_unpacklo_epi32(_mm_srli_epi32(v1, 16), zero),
                _mm_unpackhi_epi32(_mm_srli_epi32(v1, 16), zero),
            );
            acc0 = _mm_add_epi64(acc0, _mm_add_epi64(s0, s1));
            acc1 = _mm_add_epi64(acc1, _mm_add_epi64(s2, s3));

            let t0 = _mm_add_epi64(
                _mm_unpacklo_epi32(_mm_and_si128(v2, mask), zero),
                _mm_unpackhi_epi32(_mm_and_si128(v2, mask), zero),
            );
            let t1 = _mm_add_epi64(
                _mm_unpacklo_epi32(_mm_srli_epi32(v2, 16), zero),
                _mm_unpackhi_epi32(_mm_srli_epi32(v2, 16), zero),
            );
            let t2 = _mm_add_epi64(
                _mm_unpacklo_epi32(_mm_and_si128(v3, mask), zero),
                _mm_unpackhi_epi32(_mm_and_si128(v3, mask), zero),
            );
            let t3 = _mm_add_epi64(
                _mm_unpacklo_epi32(_mm_srli_epi32(v3, 16), zero),
                _mm_unpackhi_epi32(_mm_srli_epi32(v3, 16), zero),
            );
            acc0 = _mm_add_epi64(acc0, _mm_add_epi64(t0, t1));
            acc1 = _mm_add_epi64(acc1, _mm_add_epi64(t2, t3));
            ptr = ptr.add(64);
        }
        rem -= 64;
    }

    while rem >= 16 {
        // SAFETY: rem >= 16.
        unsafe {
            let v = _mm_loadu_si128(ptr.cast::<__m128i>());
            let lo = _mm_and_si128(v, mask);
            let hi = _mm_srli_epi32(v, 16);
            acc0 = _mm_add_epi64(acc0, _mm_unpacklo_epi32(lo, zero));
            acc0 = _mm_add_epi64(acc0, _mm_unpackhi_epi32(lo, zero));
            acc1 = _mm_add_epi64(acc1, _mm_unpacklo_epi32(hi, zero));
            acc1 = _mm_add_epi64(acc1, _mm_unpackhi_epi32(hi, zero));
            ptr = ptr.add(16);
        }
        rem -= 16;
    }

    let mut lanes = [0u64; 2];
    let total = _mm_add_epi64(acc0, acc1);
    // SAFETY: aligned stack array of two u64s (16 bytes).
    unsafe { _mm_storeu_si128(lanes.as_mut_ptr().cast::<__m128i>(), total) };
    let tail = &data[data.len() - rem..];
    fold_u64_to_u16(checksum_tail_scalar(tail, lanes[0] + lanes[1]))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn copy_and_checksum_sse42(dst: &mut [u8], src: &[u8]) -> u16 {
    use core::arch::x86_64::{
        __m128i, _mm_add_epi64, _mm_and_si128, _mm_loadu_si128, _mm_set1_epi32, _mm_setzero_si128,
        _mm_srli_epi32, _mm_storeu_si128, _mm_unpackhi_epi32, _mm_unpacklo_epi32,
    };
    let mask = _mm_set1_epi32(0x0000_FFFF);
    let zero = _mm_setzero_si128();
    let mut acc = zero;
    let mut sp = src.as_ptr();
    let mut dp = dst.as_mut_ptr();
    let mut rem = src.len();

    while rem >= 16 {
        // SAFETY: dst.len() == src.len() and rem >= 16.
        unsafe {
            let v = _mm_loadu_si128(sp.cast::<__m128i>());
            _mm_storeu_si128(dp.cast::<__m128i>(), v);
            let lo = _mm_and_si128(v, mask);
            let hi = _mm_srli_epi32(v, 16);
            acc = _mm_add_epi64(acc, _mm_unpacklo_epi32(lo, zero));
            acc = _mm_add_epi64(acc, _mm_unpackhi_epi32(lo, zero));
            acc = _mm_add_epi64(acc, _mm_unpacklo_epi32(hi, zero));
            acc = _mm_add_epi64(acc, _mm_unpackhi_epi32(hi, zero));
            sp = sp.add(16);
            dp = dp.add(16);
        }
        rem -= 16;
    }

    let mut lanes = [0u64; 2];
    // SAFETY: stack buffer of 16 bytes.
    unsafe { _mm_storeu_si128(lanes.as_mut_ptr().cast::<__m128i>(), acc) };
    let off = src.len() - rem;
    dst[off..].copy_from_slice(&src[off..]);
    fold_u64_to_u16(checksum_tail_scalar(&src[off..], lanes[0] + lanes[1]))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn checksum_avx2(data: &[u8]) -> u16 {
    use core::arch::x86_64::{
        __m256i, _mm256_add_epi32, _mm256_add_epi64, _mm256_and_si256, _mm256_loadu_si256,
        _mm256_set1_epi32, _mm256_setzero_si256, _mm256_srli_epi32, _mm256_storeu_si256,
        _mm256_unpackhi_epi32, _mm256_unpacklo_epi32,
    };
    let mask = _mm256_set1_epi32(0x0000_FFFF);
    let zero = _mm256_setzero_si256();
    let mut acc64 = zero;
    let mut ptr = data.as_ptr();
    let mut rem = data.len();

    // Flush 32-bit accumulators every 8192 iterations (max lane sum <= 8192 * 4 * 65535 < 2^31).
    while rem >= 128 {
        let mut a0 = zero;
        let mut a1 = zero;
        let mut a2 = zero;
        let mut a3 = zero;
        let mut iters = (rem / 128).min(8192);
        rem -= iters * 128;
        while iters > 0 {
            // SAFETY: remaining bytes cover 4 * 32 = 128 bytes per iteration.
            unsafe {
                let v0 = _mm256_loadu_si256(ptr.cast::<__m256i>());
                let v1 = _mm256_loadu_si256(ptr.add(32).cast::<__m256i>());
                let v2 = _mm256_loadu_si256(ptr.add(64).cast::<__m256i>());
                let v3 = _mm256_loadu_si256(ptr.add(96).cast::<__m256i>());
                a0 = _mm256_add_epi32(
                    a0,
                    _mm256_add_epi32(_mm256_and_si256(v0, mask), _mm256_srli_epi32(v0, 16)),
                );
                a1 = _mm256_add_epi32(
                    a1,
                    _mm256_add_epi32(_mm256_and_si256(v1, mask), _mm256_srli_epi32(v1, 16)),
                );
                a2 = _mm256_add_epi32(
                    a2,
                    _mm256_add_epi32(_mm256_and_si256(v2, mask), _mm256_srli_epi32(v2, 16)),
                );
                a3 = _mm256_add_epi32(
                    a3,
                    _mm256_add_epi32(_mm256_and_si256(v3, mask), _mm256_srli_epi32(v3, 16)),
                );
                ptr = ptr.add(128);
            }
            iters -= 1;
        }
        for a in [a0, a1, a2, a3] {
            acc64 = _mm256_add_epi64(acc64, _mm256_unpacklo_epi32(a, zero));
            acc64 = _mm256_add_epi64(acc64, _mm256_unpackhi_epi32(a, zero));
        }
    }

    while rem >= 32 {
        // SAFETY: rem >= 32.
        unsafe {
            let v = _mm256_loadu_si256(ptr.cast::<__m256i>());
            let s = _mm256_add_epi32(_mm256_and_si256(v, mask), _mm256_srli_epi32(v, 16));
            acc64 = _mm256_add_epi64(acc64, _mm256_unpacklo_epi32(s, zero));
            acc64 = _mm256_add_epi64(acc64, _mm256_unpackhi_epi32(s, zero));
            ptr = ptr.add(32);
        }
        rem -= 32;
    }

    let mut lanes = [0u64; 4];
    // SAFETY: stack buffer of 32 bytes.
    unsafe { _mm256_storeu_si256(lanes.as_mut_ptr().cast::<__m256i>(), acc64) };
    let sum = lanes[0] + lanes[1] + lanes[2] + lanes[3];
    fold_u64_to_u16(checksum_tail_scalar(&data[data.len() - rem..], sum))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn copy_and_checksum_avx2(dst: &mut [u8], src: &[u8]) -> u16 {
    use core::arch::x86_64::{
        __m256i, _mm256_add_epi32, _mm256_add_epi64, _mm256_and_si256, _mm256_loadu_si256,
        _mm256_set1_epi32, _mm256_setzero_si256, _mm256_srli_epi32, _mm256_storeu_si256,
        _mm256_unpackhi_epi32, _mm256_unpacklo_epi32,
    };
    let mask = _mm256_set1_epi32(0x0000_FFFF);
    let zero = _mm256_setzero_si256();
    let mut acc64 = zero;
    let mut sp = src.as_ptr();
    let mut dp = dst.as_mut_ptr();
    let mut rem = src.len();

    while rem >= 64 {
        let mut a0 = zero;
        let mut a1 = zero;
        let mut iters = (rem / 64).min(8192);
        rem -= iters * 64;
        while iters > 0 {
            // SAFETY: dst.len() == src.len() and 64 bytes remain.
            unsafe {
                let v0 = _mm256_loadu_si256(sp.cast::<__m256i>());
                let v1 = _mm256_loadu_si256(sp.add(32).cast::<__m256i>());
                _mm256_storeu_si256(dp.cast::<__m256i>(), v0);
                _mm256_storeu_si256(dp.add(32).cast::<__m256i>(), v1);
                a0 = _mm256_add_epi32(
                    a0,
                    _mm256_add_epi32(_mm256_and_si256(v0, mask), _mm256_srli_epi32(v0, 16)),
                );
                a1 = _mm256_add_epi32(
                    a1,
                    _mm256_add_epi32(_mm256_and_si256(v1, mask), _mm256_srli_epi32(v1, 16)),
                );
                sp = sp.add(64);
                dp = dp.add(64);
            }
            iters -= 1;
        }
        let s = _mm256_add_epi32(a0, a1);
        acc64 = _mm256_add_epi64(acc64, _mm256_unpacklo_epi32(s, zero));
        acc64 = _mm256_add_epi64(acc64, _mm256_unpackhi_epi32(s, zero));
    }

    while rem >= 32 {
        // SAFETY: dst.len() == src.len() and rem >= 32.
        unsafe {
            let v = _mm256_loadu_si256(sp.cast::<__m256i>());
            _mm256_storeu_si256(dp.cast::<__m256i>(), v);
            let s = _mm256_add_epi32(_mm256_and_si256(v, mask), _mm256_srli_epi32(v, 16));
            acc64 = _mm256_add_epi64(acc64, _mm256_unpacklo_epi32(s, zero));
            acc64 = _mm256_add_epi64(acc64, _mm256_unpackhi_epi32(s, zero));
            sp = sp.add(32);
            dp = dp.add(32);
        }
        rem -= 32;
    }

    let mut lanes = [0u64; 4];
    // SAFETY: stack buffer of 32 bytes.
    unsafe { _mm256_storeu_si256(lanes.as_mut_ptr().cast::<__m256i>(), acc64) };
    let off = src.len() - rem;
    dst[off..].copy_from_slice(&src[off..]);
    let sum = lanes[0] + lanes[1] + lanes[2] + lanes[3];
    fold_u64_to_u16(checksum_tail_scalar(&src[off..], sum))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
unsafe fn checksum_avx512(data: &[u8]) -> u16 {
    use core::arch::x86_64::{
        __m512i, _mm512_add_epi32, _mm512_add_epi64, _mm512_and_si512, _mm512_loadu_si512,
        _mm512_reduce_add_epi64, _mm512_set1_epi32, _mm512_setzero_si512, _mm512_srli_epi32,
        _mm512_unpackhi_epi32, _mm512_unpacklo_epi32,
    };
    let mask = _mm512_set1_epi32(0x0000_FFFF);
    let zero = _mm512_setzero_si512();
    let mut acc64 = zero;
    let mut ptr = data.as_ptr();
    let mut rem = data.len();

    while rem >= 256 {
        let mut a0 = zero;
        let mut a1 = zero;
        let mut a2 = zero;
        let mut a3 = zero;
        let mut iters = (rem / 256).min(8192);
        rem -= iters * 256;
        while iters > 0 {
            // SAFETY: 256 bytes available.
            unsafe {
                let v0 = _mm512_loadu_si512(ptr.cast::<__m512i>());
                let v1 = _mm512_loadu_si512(ptr.add(64).cast::<__m512i>());
                let v2 = _mm512_loadu_si512(ptr.add(128).cast::<__m512i>());
                let v3 = _mm512_loadu_si512(ptr.add(192).cast::<__m512i>());
                a0 = _mm512_add_epi32(
                    a0,
                    _mm512_add_epi32(_mm512_and_si512(v0, mask), _mm512_srli_epi32(v0, 16)),
                );
                a1 = _mm512_add_epi32(
                    a1,
                    _mm512_add_epi32(_mm512_and_si512(v1, mask), _mm512_srli_epi32(v1, 16)),
                );
                a2 = _mm512_add_epi32(
                    a2,
                    _mm512_add_epi32(_mm512_and_si512(v2, mask), _mm512_srli_epi32(v2, 16)),
                );
                a3 = _mm512_add_epi32(
                    a3,
                    _mm512_add_epi32(_mm512_and_si512(v3, mask), _mm512_srli_epi32(v3, 16)),
                );
                ptr = ptr.add(256);
            }
            iters -= 1;
        }
        for a in [a0, a1, a2, a3] {
            acc64 = _mm512_add_epi64(acc64, _mm512_unpacklo_epi32(a, zero));
            acc64 = _mm512_add_epi64(acc64, _mm512_unpackhi_epi32(a, zero));
        }
    }

    while rem >= 64 {
        // SAFETY: 64 bytes available.
        unsafe {
            let v = _mm512_loadu_si512(ptr.cast::<__m512i>());
            let s = _mm512_add_epi32(_mm512_and_si512(v, mask), _mm512_srli_epi32(v, 16));
            acc64 = _mm512_add_epi64(acc64, _mm512_unpacklo_epi32(s, zero));
            acc64 = _mm512_add_epi64(acc64, _mm512_unpackhi_epi32(s, zero));
            ptr = ptr.add(64);
        }
        rem -= 64;
    }

    let sum = _mm512_reduce_add_epi64(acc64) as u64;
    fold_u64_to_u16(checksum_tail_scalar(&data[data.len() - rem..], sum))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
unsafe fn copy_and_checksum_avx512(dst: &mut [u8], src: &[u8]) -> u16 {
    use core::arch::x86_64::{
        __m512i, _mm512_add_epi32, _mm512_add_epi64, _mm512_and_si512, _mm512_loadu_si512,
        _mm512_reduce_add_epi64, _mm512_set1_epi32, _mm512_setzero_si512, _mm512_srli_epi32,
        _mm512_storeu_si512, _mm512_unpackhi_epi32, _mm512_unpacklo_epi32,
    };
    let mask = _mm512_set1_epi32(0x0000_FFFF);
    let zero = _mm512_setzero_si512();
    let mut acc64 = zero;
    let mut sp = src.as_ptr();
    let mut dp = dst.as_mut_ptr();
    let mut rem = src.len();

    while rem >= 64 {
        // SAFETY: dst.len() == src.len() and rem >= 64.
        unsafe {
            let v = _mm512_loadu_si512(sp.cast::<__m512i>());
            _mm512_storeu_si512(dp.cast::<__m512i>(), v);
            let s = _mm512_add_epi32(_mm512_and_si512(v, mask), _mm512_srli_epi32(v, 16));
            acc64 = _mm512_add_epi64(acc64, _mm512_unpacklo_epi32(s, zero));
            acc64 = _mm512_add_epi64(acc64, _mm512_unpackhi_epi32(s, zero));
            sp = sp.add(64);
            dp = dp.add(64);
        }
        rem -= 64;
    }

    let off = src.len() - rem;
    dst[off..].copy_from_slice(&src[off..]);
    let sum = _mm512_reduce_add_epi64(acc64) as u64;
    fold_u64_to_u16(checksum_tail_scalar(&src[off..], sum))
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn checksum_neon(data: &[u8]) -> u16 {
    use core::arch::aarch64::{
        vaddq_u64, vaddvq_u64, vdupq_n_u64, vld1q_u8, vpaddlq_u16, vpaddlq_u32,
        vreinterpretq_u16_u8,
    };
    let mut acc = vdupq_n_u64(0);
    let mut ptr = data.as_ptr();
    let mut rem = data.len();

    while rem >= 16 {
        // SAFETY: rem >= 16.
        unsafe {
            let v = vreinterpretq_u16_u8(vld1q_u8(ptr));
            acc = vaddq_u64(acc, vpaddlq_u32(vpaddlq_u16(v)));
            ptr = ptr.add(16);
        }
        rem -= 16;
    }

    let sum = vaddvq_u64(acc);
    fold_u64_to_u16(checksum_tail_scalar(&data[data.len() - rem..], sum))
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn copy_and_checksum_neon(dst: &mut [u8], src: &[u8]) -> u16 {
    use core::arch::aarch64::{
        vaddq_u64, vaddvq_u64, vdupq_n_u64, vld1q_u8, vpaddlq_u16, vpaddlq_u32,
        vreinterpretq_u16_u8, vst1q_u8,
    };
    let mut acc = vdupq_n_u64(0);
    let mut sp = src.as_ptr();
    let mut dp = dst.as_mut_ptr();
    let mut rem = src.len();

    while rem >= 16 {
        // SAFETY: dst.len() == src.len() and rem >= 16.
        unsafe {
            let vb = vld1q_u8(sp);
            vst1q_u8(dp, vb);
            acc = vaddq_u64(acc, vpaddlq_u32(vpaddlq_u16(vreinterpretq_u16_u8(vb))));
            sp = sp.add(16);
            dp = dp.add(16);
        }
        rem -= 16;
    }

    let off = src.len() - rem;
    dst[off..].copy_from_slice(&src[off..]);
    let sum = vaddvq_u64(acc);
    fold_u64_to_u16(checksum_tail_scalar(&src[off..], sum))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c_reference_in_checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u32::from(u16::from_ne_bytes([data[i], data[i + 1]]));
            i += 2;
        }
        if i < data.len() {
            sum += u32::from(u16::from_ne_bytes([data[i], 0]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn checksum_matches_c_reference_and_self_verifies() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        let mut buf = [0u8; 2048];
        let mut dst = [0u8; 2048];
        for len in [
            0usize, 1, 2, 3, 15, 16, 17, 30, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 1280,
            1460, 2047,
        ] {
            for b in &mut buf[..len] {
                *b = next() as u8;
            }
            let expected = c_reference_in_checksum(&buf[..len]);
            for level in [
                SimdLevel::Scalar,
                SimdLevel::Neon,
                SimdLevel::Sse42,
                SimdLevel::Avx2,
                SimdLevel::Avx512Bw,
                SimdLevel::Avx512Icelake,
            ] {
                assert_eq!(checksum_rfc1071_with_level(&buf[..len], level), expected);
                dst[..len].fill(0xAA);
                let ck = copy_and_checksum_with_level(&mut dst[..len], &buf[..len], level);
                assert_eq!(ck, expected);
                assert_eq!(&dst[..len], &buf[..len]);
            }
            if len >= 24 {
                buf[22] = 0;
                buf[23] = 0;
                let ck = checksum_rfc1071(&buf[..len]);
                let raw = ck.to_ne_bytes();
                buf[22] = raw[0];
                buf[23] = raw[1];
                assert_eq!(checksum_rfc1071(&buf[..len]), 0);
                assert_eq!(c_reference_in_checksum(&buf[..len]), 0);
            }
        }
    }
}
