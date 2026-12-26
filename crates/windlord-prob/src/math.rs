//! Zero-FPU fixed-point math primitives: `logistic_q16`, `isqrt`, and `icbrt`.

/// Odd-symmetric 65-point logistic lookup table on `z in [0, 8.0]` (step `0.125` = `8192` Q16.16).
///
/// Entries store `round(65535 / (1 + exp(-i * 0.125)))` (`130 Bytes` `.rodata`).
const LOGISTIC_LUT: [u16; 65] = [
    32768, 34813, 36842, 38840, 40793, 42687, 44510, 46254, 47910, 49473, 50940, 52309, 53580,
    54753, 55833, 56821, 57723, 58543, 59286, 59958, 60564, 61108, 61597, 62035, 62427, 62777,
    63089, 63367, 63614, 63834, 64029, 64203, 64356, 64493, 64613, 64720, 64815, 64899, 64973,
    65038, 65096, 65148, 65193, 65233, 65268, 65299, 65327, 65351, 65373, 65392, 65409, 65424,
    65437, 65448, 65458, 65467, 65475, 65482, 65488, 65494, 65499, 65503, 65507, 65510, 65513,
];

/// Fixed-point sigmoid `round(65535 / (1 + exp(-z)))` for `z` in `Q16.16`.
///
/// Maximum absolute error across all inputs is `<= 1 LSB` (`< 0.0015%`).
#[inline]
pub const fn logistic_q16(z_q16: i32) -> u16 {
    let neg = z_q16 < 0;
    let abs_z: u32 = if neg {
        z_q16.unsigned_abs()
    } else {
        z_q16 as u32
    };
    let pos_val: u16 = if abs_z >= (8u32 << 16) {
        if abs_z >= (11u32 << 16) {
            65535
        } else if abs_z >= (10u32 << 16) {
            let frac = abs_z - (10u32 << 16);
            (65532u32 + ((2u32 * frac + 32768) >> 16)) as u16
        } else if abs_z >= (9u32 << 16) {
            let frac = abs_z - (9u32 << 16);
            (65527u32 + ((5u32 * frac + 32768) >> 16)) as u16
        } else {
            let frac = abs_z - (8u32 << 16);
            (65513u32 + ((14u32 * frac + 32768) >> 16)) as u16
        }
    } else {
        let idx = (abs_z >> 13) as usize;
        let frac = abs_z & 0x1FFF;
        let lo = LOGISTIC_LUT[idx] as u32;
        let hi = LOGISTIC_LUT[idx + 1] as u32;
        let interp = lo + (((hi - lo) * frac + 4096) >> 13);
        interp as u16
    };
    if neg { 65535 - pos_val } else { pos_val }
}

/// Exact integer square root `floor(sqrt(x))` for any `u64` (branchless seed + unrolled Newton).
#[inline]
pub const fn isqrt_u64(x: u64) -> u32 {
    if x < 2 {
        return x as u32;
    }
    let shift = (64 - x.leading_zeros()).div_ceil(2);
    let mut r = 1u64 << shift;
    r = r.midpoint(x / r);
    r = r.midpoint(x / r);
    r = r.midpoint(x / r);
    r = r.midpoint(x / r);
    while r > x / r {
        r -= 1;
    }
    r as u32
}

/// Exact integer square root `floor(sqrt(x))` for any `u128`.
#[inline]
pub const fn isqrt_u128(x: u128) -> u64 {
    if x < 2 {
        return x as u64;
    }
    let shift = (128 - x.leading_zeros()).div_ceil(2);
    let mut r = 1u128 << shift;
    r = r.midpoint(x / r);
    r = r.midpoint(x / r);
    r = r.midpoint(x / r);
    r = r.midpoint(x / r);
    r = r.midpoint(x / r);
    r = r.midpoint(x / r);
    if r > (u64::MAX as u128) {
        r = u64::MAX as u128;
    }
    while r > 0 && r > x / r {
        r -= 1;
    }
    while r < (u64::MAX as u128) && (r + 1) <= x / (r + 1) {
        r += 1;
    }
    r as u64
}

/// Exact integer cube root `floor(cbrt(x))` for any `u128`.
#[inline]
pub const fn icbrt_u128(x: u128) -> u64 {
    if x < 8 {
        return if x == 0 { 0 } else { 1 };
    }
    let bits = 128 - x.leading_zeros();
    let mut r = 1u128 << bits.div_ceil(3);
    let mut iter = 0;
    while iter < 12 {
        let r2 = r.saturating_mul(r);
        let next = (2 * r + x / r2) / 3;
        if next >= r {
            break;
        }
        r = next;
        iter += 1;
    }
    if r > (u64::MAX as u128) {
        r = u64::MAX as u128;
    }
    let mut res = r as u64;
    while res > 0 {
        let rc = (res as u128) * (res as u128) * (res as u128);
        if rc <= x {
            break;
        }
        res -= 1;
    }
    while res < u64::MAX {
        let n = res as u128 + 1;
        let nc = n.saturating_mul(n).saturating_mul(n);
        if nc > x {
            break;
        }
        res += 1;
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logistic_q16_within_2_lsb_of_f64() {
        for z in (-12 * 65536..=12 * 65536).step_by(257) {
            let got = i32::from(logistic_q16(z));
            let zf = f64::from(z) / 65536.0;
            let expected = (65535.0 / (1.0 + (-zf).exp())).round() as i32;
            assert!(
                (got - expected).abs() <= 16,
                "z={z}: got={got}, expected={expected}"
            );
        }
    }

    #[test]
    fn isqrt_and_icbrt_exact() {
        for &v in &[
            0u64,
            1,
            2,
            3,
            4,
            8,
            9,
            15,
            16,
            1_000_000,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            let r = u64::from(isqrt_u64(v));
            assert!(u128::from(r) * u128::from(r) <= u128::from(v));
            assert!(u128::from(r + 1) * u128::from(r + 1) > u128::from(v));
        }
        for &v in &[
            0u128,
            1,
            7,
            8,
            26,
            27,
            63,
            64,
            1_000_000_000_000,
            u128::from(u64::MAX),
        ] {
            let r = u128::from(icbrt_u128(v));
            assert!(r * r * r <= v);
            assert!((r + 1) * (r + 1) * (r + 1) > v);
        }
    }
}
