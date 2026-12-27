//! Runtime and compile-time CPU SIMD level detection and clamping.
//!
//! Modeled after `dredge-simd::platform`: callers may request any [`SimdLevel`],
//! and [`effective_simd_level`] monotonically clamps it to what the host CPU
//! actually supports so lower levels can be tested/benchmarked safely.

use core::sync::atomic::{AtomicU32, Ordering};

/// Supported CPU architectures for SIMD dispatch.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Arch {
    /// Generic fallback architecture.
    Other = 0,
    /// 64-bit x86 (`x86_64`).
    X86_64 = 1,
    /// 64-bit ARM (`aarch64`).
    Aarch64 = 2,
}

/// Ordered SIMD instruction set levels supported by Windlord kernels.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SimdLevel {
    /// Portable scalar fallback.
    Scalar = 0,
    /// ARM AArch64 NEON (128-bit).
    Neon = 1,
    /// x86-64 SSE4.2 + POPCNT (128-bit).
    Sse42 = 2,
    /// x86-64 AVX2 + BMI1 + BMI2 + POPCNT (256-bit).
    Avx2 = 3,
    /// x86-64 AVX-512F + BW + VL + POPCNT (512-bit).
    Avx512Bw = 4,
    /// x86-64 IceLake/Zen4 AVX-512 (adds VBMI + VPOPCNTDQ).
    Avx512Icelake = 5,
}

/// Detected host architecture and maximum supported SIMD level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Platform {
    /// Target architecture.
    pub arch: Arch,
    /// Highest verified SIMD level on this host.
    pub simd_level: SimdLevel,
}

impl Platform {
    /// Constructs a portable scalar platform descriptor for the current arch.
    #[inline]
    pub const fn scalar() -> Self {
        Self {
            arch: host_arch(),
            simd_level: SimdLevel::Scalar,
        }
    }

    /// Encodes `(arch, simd_level)` into a non-zero atomic-friendly `u32` (bit 16 set).
    #[inline]
    pub const fn encode(self) -> u32 {
        (1u32 << 16) | ((self.arch as u32) << 8) | (self.simd_level as u32)
    }

    /// Decodes a value produced by [`Self::encode`].
    #[inline]
    pub const fn decode(raw: u32) -> Option<Self> {
        if (raw & (1u32 << 16)) == 0 {
            return None;
        }
        let arch = match (raw >> 8) & 0xFF {
            0 => Arch::Other,
            1 => Arch::X86_64,
            2 => Arch::Aarch64,
            _ => return None,
        };
        let simd_level = match raw & 0xFF {
            0 => SimdLevel::Scalar,
            1 => SimdLevel::Neon,
            2 => SimdLevel::Sse42,
            3 => SimdLevel::Avx2,
            4 => SimdLevel::Avx512Bw,
            5 => SimdLevel::Avx512Icelake,
            _ => return None,
        };
        Some(Self { arch, simd_level })
    }

    /// Returns `true` if `self` can execute safely on `runtime`.
    #[inline]
    pub fn is_supported_on(self, runtime: Platform) -> bool {
        if self.simd_level == SimdLevel::Scalar {
            return true;
        }
        self.arch == runtime.arch && self.simd_level <= runtime.simd_level
    }
}

/// Returns the compile-time target architecture.
#[inline]
pub const fn host_arch() -> Arch {
    #[cfg(target_arch = "x86_64")]
    {
        Arch::X86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        Arch::Aarch64
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Arch::Other
    }
}

#[cfg(feature = "std")]
fn detect_host_platform() -> Platform {
    #[cfg(target_arch = "x86_64")]
    {
        let simd_level = if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
            && std::arch::is_x86_feature_detected!("avx512vl")
            && std::arch::is_x86_feature_detected!("avx512vbmi")
            && std::arch::is_x86_feature_detected!("avx512vpopcntdq")
            && std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("popcnt")
        {
            SimdLevel::Avx512Icelake
        } else if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
            && std::arch::is_x86_feature_detected!("avx512vl")
            && std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("popcnt")
        {
            SimdLevel::Avx512Bw
        } else if std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("bmi1")
            && std::arch::is_x86_feature_detected!("bmi2")
            && std::arch::is_x86_feature_detected!("popcnt")
        {
            SimdLevel::Avx2
        } else if std::arch::is_x86_feature_detected!("sse4.2")
            && std::arch::is_x86_feature_detected!("popcnt")
        {
            SimdLevel::Sse42
        } else {
            SimdLevel::Scalar
        };
        Platform {
            arch: Arch::X86_64,
            simd_level,
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let simd_level = if std::arch::is_aarch64_feature_detected!("neon") {
            SimdLevel::Neon
        } else {
            SimdLevel::Scalar
        };
        Platform {
            arch: Arch::Aarch64,
            simd_level,
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Platform::scalar()
    }
}

#[cfg(not(feature = "std"))]
const fn detect_host_platform() -> Platform {
    #[cfg(target_arch = "x86_64")]
    {
        let simd_level = if cfg!(target_feature = "avx512f")
            && cfg!(target_feature = "avx512bw")
            && cfg!(target_feature = "avx512vl")
            && cfg!(target_feature = "avx512vbmi")
            && cfg!(target_feature = "avx512vpopcntdq")
            && cfg!(target_feature = "avx2")
            && cfg!(target_feature = "popcnt")
        {
            SimdLevel::Avx512Icelake
        } else if cfg!(target_feature = "avx512f")
            && cfg!(target_feature = "avx512bw")
            && cfg!(target_feature = "avx512vl")
            && cfg!(target_feature = "avx2")
            && cfg!(target_feature = "popcnt")
        {
            SimdLevel::Avx512Bw
        } else if cfg!(target_feature = "avx2")
            && cfg!(target_feature = "bmi1")
            && cfg!(target_feature = "bmi2")
            && cfg!(target_feature = "popcnt")
        {
            SimdLevel::Avx2
        } else if cfg!(target_feature = "sse4.2") && cfg!(target_feature = "popcnt") {
            SimdLevel::Sse42
        } else {
            SimdLevel::Scalar
        };
        Platform {
            arch: Arch::X86_64,
            simd_level,
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let simd_level = if cfg!(target_feature = "neon") {
            SimdLevel::Neon
        } else {
            SimdLevel::Scalar
        };
        Platform {
            arch: Arch::Aarch64,
            simd_level,
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Platform::scalar()
    }
}

/// Returns the cached host [`Platform`]. Safe in both `std` and `no_std` builds.
#[inline]
pub fn host_platform() -> Platform {
    static CACHED: AtomicU32 = AtomicU32::new(0);
    let raw = CACHED.load(Ordering::Relaxed);
    if let Some(p) = Platform::decode(raw) {
        return p;
    }
    let detected = detect_host_platform();
    CACHED.store(detected.encode(), Ordering::Relaxed);
    detected
}

/// Clamps `requested` to the highest SIMD level actually supported on this host.
#[inline]
pub fn effective_simd_level(requested: SimdLevel) -> SimdLevel {
    if requested == SimdLevel::Scalar {
        return SimdLevel::Scalar;
    }
    let host = host_platform();
    match (host.arch, requested) {
        (Arch::Aarch64, SimdLevel::Neon) => {
            if host.simd_level >= SimdLevel::Neon {
                SimdLevel::Neon
            } else {
                SimdLevel::Scalar
            }
        }
        (Arch::Aarch64, _) => host.simd_level,
        (Arch::X86_64, SimdLevel::Neon) | (Arch::Other, _) => SimdLevel::Scalar,
        (Arch::X86_64, req) => {
            if host.simd_level == SimdLevel::Scalar {
                SimdLevel::Scalar
            } else if req <= host.simd_level {
                req
            } else {
                host.simd_level
            }
        }
    }
}

/// Parses a human-readable SIMD level name (`scalar`, `neon`, `sse42`, `avx2`, `avx512bw`, `avx512icelake`).
#[inline]
pub fn parse_simd_level(name: &str) -> Option<SimdLevel> {
    if name.eq_ignore_ascii_case("scalar") {
        Some(SimdLevel::Scalar)
    } else if name.eq_ignore_ascii_case("neon") {
        Some(SimdLevel::Neon)
    } else if name.eq_ignore_ascii_case("sse42") || name.eq_ignore_ascii_case("sse4.2") {
        Some(SimdLevel::Sse42)
    } else if name.eq_ignore_ascii_case("avx2") {
        Some(SimdLevel::Avx2)
    } else if name.eq_ignore_ascii_case("avx512bw") || name.eq_ignore_ascii_case("avx512") {
        Some(SimdLevel::Avx512Bw)
    } else if name.eq_ignore_ascii_case("avx512icelake") || name.eq_ignore_ascii_case("icelake") {
        Some(SimdLevel::Avx512Icelake)
    } else {
        None
    }
}
