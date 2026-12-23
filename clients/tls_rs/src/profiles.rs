use wreq::{
    Emulation, Group, IntoEmulation,
    header::HeaderMap,
    http2::{Http2Options, PseudoId, PseudoOrder},
    tls::{AlpnProtocol, TlsOptions, TlsVersion},
};
use wreq_util::Emulation as UtilEmulation;

/// Supported transport profiles derived from static analysis of the APK (Java + .so).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsProfile {
    /// OkHttp 3.12.4 (`ConnectionSpec.MODERN_TLS`) + Android Conscrypt (BoringSSL) + exact OkHttp HTTP/2 framing.
    ///
    /// - TLS: TLS 1.2..1.3, X25519:P-256:P-384, OkHttp APPROVED_CIPHER_SUITES order, ALPN h2/http1.1,
    ///   session tickets enabled, OCSP stapling enabled, no GREASE.
    /// - HTTP/2: SETTINGS [(4, 16777216)] only, WINDOW_UPDATE(0, 16711681), pseudo-headers m,p,a,s.
    OkHttpShopee,

    /// Stricter Android 14-16 Conscrypt variant (`RESTRICTED_CIPHER_SUITES` + ECDHE AES-CBC, no RSA-kex, no OCSP).
    /// Keeps exact OkHttp 3.12.4 HTTP/2 settings and pseudo-header order.
    OkHttpConscryptStrict,

    /// Cronet 102.0.5005.61 (`libcronet.102.0.5005.61.so` + `CronetConfiguration`).
    /// Chromium 102 BoringSSL (GREASE, Brotli cert compression, ALPS h2, SCT, OCSP) + Quiche HTTP/2 framing.
    Cronet102,

    /// OkHttp 3.12.4 HTTP/2 framing (`SETTINGS [(4, 16777216)]`, `WINDOW_UPDATE 16711681`, `m,p,a,s`)
    /// paired with Chromium 102 BoringSSL TLS (GREASE + 517B padding + Brotli + SCT + OCSP).
    OkHttpWithCronetTls,

    /// Exact wire-captured Pixel 6 (Android 16 `BP4A.251205.006`) + Shopee 3.86.40 OkHttp+Conscrypt profile.
    ///
    /// Captured from unproxied `wlan0` pcap (`JA3=f79b6bad2ad0641e1921aef10262856b`, `rec_len=517`):
    /// - 15 ciphers (no 3DES `0x000a`, ECDSA before RSA, ChaCha after AES-GCM within each key type)
    /// - Extensions `[0, 23, 65281, 10, 11, 35, 16, 5, 13, 51, 45, 43, 21]` (no GREASE, no Brotli/SCT/ALPS)
    /// - OkHttp 3.12.4 HTTP/2 (`SETTINGS [(4, 16777216)]`, `WINDOW_UPDATE 16711681`, `m,p,a,s`)
    OkHttpAndroid16,

    /// Cronet 102 BoringSSL TLS with dynamic TLS extension permutation (`permute_extensions=true`) + Quiche H2.
    Cronet102Perm,

    /// Chromium/Cronet 108 BoringSSL TLS (`permute_extensions=true`, PSK) + Quiche HTTP/2 v2.
    Cronet108,

    /// Chromium/Cronet 116 BoringSSL TLS (`permute_extensions=true`, ECH GREASE, PSK) + Quiche HTTP/2 v2.
    Cronet116,

    /// Chromium/Cronet 120 BoringSSL TLS (`permute_extensions=true`, ECH GREASE, PSK) + Quiche HTTP/2 v3.
    Cronet120,

    /// Chromium/Cronet 124 BoringSSL TLS (Kyber768 PQ key share, `permute_extensions=true`, ECH GREASE, PSK) + Quiche HTTP/2 v3.
    Cronet124,

    /// Hybrid Chrome101 BoringSSL TLS with dynamic extension permutation (`permute_extensions=true`) + OkHttp H2.
    OkHttpCronetPerm,

    /// Chromium/Cronet 108 BoringSSL TLS (fixed extension order) + Quiche HTTP/2 v2.
    Cronet108Fixed,

    /// Chromium/Cronet 116 BoringSSL TLS (fixed extension order, ECH GREASE, PSK) + Quiche HTTP/2 v2.
    Cronet116Fixed,

    /// Chromium/Cronet 120 BoringSSL TLS (fixed extension order, ECH GREASE, PSK) + Quiche HTTP/2 v3.
    Cronet120Fixed,

    /// Chromium/Cronet 124 BoringSSL TLS (fixed extension order, Kyber768, ECH GREASE, PSK) + Quiche HTTP/2 v3.
    Cronet124Fixed,

    /// OkHttp 4.10 + Android Conscrypt TLS/H2 (no Shopee header overrides).
    OkHttp410,

    /// OkHttp 4.12 + Android Conscrypt TLS/H2 (no Shopee header overrides).
    OkHttp412,
}

impl TlsProfile {
    pub fn from_name(name: &str) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "okhttp_shopee" | "okhttp" | "okhttp3" | "okhttp3_12" => Ok(Self::OkHttpShopee),
            "okhttp_conscrypt_strict" | "okhttp_strict" | "conscrypt_strict" => {
                Ok(Self::OkHttpConscryptStrict)
            }
            "cronet_102" | "cronet" | "cronet102" => Ok(Self::Cronet102),
            "okhttp_cronet_tls" | "okhttp_hybrid" => Ok(Self::OkHttpWithCronetTls),
            "okhttp_android16" | "android16_okhttp" | "pixel6_okhttp" => Ok(Self::OkHttpAndroid16),
            "cronet_102_perm" | "cronet_perm" | "cronet102_perm" => Ok(Self::Cronet102Perm),
            "cronet_108" | "cronet108" => Ok(Self::Cronet108),
            "cronet_116" | "cronet116" => Ok(Self::Cronet116),
            "cronet_120" | "cronet120" => Ok(Self::Cronet120),
            "cronet_124" | "cronet124" => Ok(Self::Cronet124),
            "okhttp_cronet_perm" | "okhttp_hybrid_perm" => Ok(Self::OkHttpCronetPerm),
            "cronet_108_fixed" | "cronet108_fixed" => Ok(Self::Cronet108Fixed),
            "cronet_116_fixed" | "cronet116_fixed" => Ok(Self::Cronet116Fixed),
            "cronet_120_fixed" | "cronet120_fixed" => Ok(Self::Cronet120Fixed),
            "cronet_124_fixed" | "cronet124_fixed" => Ok(Self::Cronet124Fixed),
            "okhttp_410" | "okhttp4_10" | "okhttp_4_10" => Ok(Self::OkHttp410),
            "okhttp_412" | "okhttp4_12" | "okhttp_4_12" => Ok(Self::OkHttp412),
            other => Err(format!(
                "unsupported TLS profile '{other}'; expected one of: {}",
                Self::all_names().join(", ")
            )),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::OkHttpShopee => "okhttp_shopee",
            Self::OkHttpConscryptStrict => "okhttp_conscrypt_strict",
            Self::Cronet102 => "cronet_102",
            Self::OkHttpWithCronetTls => "okhttp_cronet_tls",
            Self::OkHttpAndroid16 => "okhttp_android16",
            Self::Cronet102Perm => "cronet_102_perm",
            Self::Cronet108 => "cronet_108",
            Self::Cronet116 => "cronet_116",
            Self::Cronet120 => "cronet_120",
            Self::Cronet124 => "cronet_124",
            Self::OkHttpCronetPerm => "okhttp_cronet_perm",
            Self::Cronet108Fixed => "cronet_108_fixed",
            Self::Cronet116Fixed => "cronet_116_fixed",
            Self::Cronet120Fixed => "cronet_120_fixed",
            Self::Cronet124Fixed => "cronet_124_fixed",
            Self::OkHttp410 => "okhttp_410",
            Self::OkHttp412 => "okhttp_412",
        }
    }

    pub fn all_names() -> &'static [&'static str] {
        &[
            "okhttp_shopee",
            "okhttp_conscrypt_strict",
            "cronet_102",
            "okhttp_cronet_tls",
            "okhttp_android16",
            "cronet_102_perm",
            "cronet_108",
            "cronet_116",
            "cronet_120",
            "cronet_124",
            "okhttp_cronet_perm",
            "cronet_108_fixed",
            "cronet_116_fixed",
            "cronet_120_fixed",
            "cronet_124_fixed",
            "okhttp_410",
            "okhttp_412",
        ]
    }

    /// Build `wreq::Emulation` for the chosen profile (default extension permutation policy).
    pub fn build_emulation(self, http2_mode: Option<bool>) -> Emulation {
        self.build_emulation_with_options(http2_mode, None)
    }

    /// Build `wreq::Emulation` with an optional override for `permute_extensions`.
    pub fn build_emulation_with_options(
        self,
        http2_mode: Option<bool>,
        permute_override: Option<bool>,
    ) -> Emulation {
        match self {
            Self::OkHttpShopee => build_okhttp_emulation(
                self.name(),
                true,
                OKHTTP_APPROVED_CIPHERS,
                http2_mode,
                permute_override,
            ),
            Self::OkHttpConscryptStrict => build_okhttp_emulation(
                self.name(),
                false,
                CONSCRYPT_STRICT_CIPHERS,
                http2_mode,
                permute_override,
            ),
            Self::OkHttpAndroid16 => build_okhttp_emulation(
                self.name(),
                true,
                OKHTTP_ANDROID16_CIPHERS,
                http2_mode,
                permute_override,
            ),
            Self::Cronet102 => build_chromium_emulation(
                UtilEmulation::Chrome101,
                http2_mode,
                permute_override.unwrap_or(false),
                false,
                true,
                false,
            ),
            Self::OkHttpWithCronetTls => build_chromium_emulation(
                UtilEmulation::Chrome101,
                http2_mode,
                permute_override.unwrap_or(false),
                false,
                true,
                true,
            ),
            Self::Cronet102Perm => build_chromium_emulation(
                UtilEmulation::Chrome101,
                http2_mode,
                permute_override.unwrap_or(true),
                false,
                true,
                false,
            ),
            Self::Cronet108 => build_chromium_emulation(
                UtilEmulation::Chrome108,
                http2_mode,
                permute_override.unwrap_or(true),
                false,
                true,
                false,
            ),
            Self::Cronet116 => build_chromium_emulation(
                UtilEmulation::Chrome116,
                http2_mode,
                permute_override.unwrap_or(true),
                true,
                true,
                false,
            ),
            Self::Cronet120 => build_chromium_emulation(
                UtilEmulation::Chrome120,
                http2_mode,
                permute_override.unwrap_or(true),
                true,
                true,
                false,
            ),
            Self::Cronet124 => build_chromium_emulation(
                UtilEmulation::Chrome124,
                http2_mode,
                permute_override.unwrap_or(true),
                true,
                true,
                false,
            ),
            Self::OkHttpCronetPerm => build_chromium_emulation(
                UtilEmulation::Chrome101,
                http2_mode,
                permute_override.unwrap_or(true),
                false,
                true,
                true,
            ),
            Self::Cronet108Fixed => build_chromium_emulation(
                UtilEmulation::Chrome108,
                http2_mode,
                permute_override.unwrap_or(false),
                false,
                true,
                false,
            ),
            Self::Cronet116Fixed => build_chromium_emulation(
                UtilEmulation::Chrome116,
                http2_mode,
                permute_override.unwrap_or(false),
                true,
                true,
                false,
            ),
            Self::Cronet120Fixed => build_chromium_emulation(
                UtilEmulation::Chrome120,
                http2_mode,
                permute_override.unwrap_or(false),
                true,
                true,
                false,
            ),
            Self::Cronet124Fixed => build_chromium_emulation(
                UtilEmulation::Chrome124,
                http2_mode,
                permute_override.unwrap_or(false),
                true,
                true,
                false,
            ),
            Self::OkHttp410 => {
                build_util_okhttp_emulation(UtilEmulation::OkHttp4_10, http2_mode, permute_override)
            }
            Self::OkHttp412 => {
                build_util_okhttp_emulation(UtilEmulation::OkHttp4_12, http2_mode, permute_override)
            }
        }
    }
}

fn build_chromium_emulation(
    base: impl IntoEmulation,
    http2_mode: Option<bool>,
    permute_extensions: bool,
    enable_ech_grease: bool,
    pre_shared_key: bool,
    okhttp_h2: bool,
) -> Emulation {
    let mut emu = base.into_emulation();
    if let Some(ref mut tls) = emu.tls_options {
        tls.pre_shared_key = pre_shared_key;
        tls.permute_extensions = Some(permute_extensions);
        tls.enable_ech_grease = enable_ech_grease;
        if matches!(http2_mode, Some(false)) {
            tls.alpn_protocols = Some(std::borrow::Cow::Borrowed(&[AlpnProtocol::HTTP1]));
        }
    }
    if matches!(http2_mode, Some(false)) {
        emu.http2_options = None;
    } else if okhttp_h2 {
        emu.http2_options = Some(build_okhttp_http2_options());
    }
    emu.headers = HeaderMap::new();
    emu.orig_headers = wreq::header::OrigHeaderMap::new();
    emu
}

fn build_util_okhttp_emulation(
    base: impl IntoEmulation,
    http2_mode: Option<bool>,
    permute_override: Option<bool>,
) -> Emulation {
    let mut emu = base.into_emulation();
    if let Some(ref mut tls) = emu.tls_options {
        tls.pre_shared_key = true;
        if let Some(perm) = permute_override {
            tls.permute_extensions = Some(perm);
        }
        if matches!(http2_mode, Some(false)) {
            tls.alpn_protocols = Some(std::borrow::Cow::Borrowed(&[AlpnProtocol::HTTP1]));
        }
    }
    if matches!(http2_mode, Some(false)) {
        emu.http2_options = None;
    }
    emu.headers = HeaderMap::new();
    emu.orig_headers = wreq::header::OrigHeaderMap::new();
    emu
}

const OKHTTP_CURVES: &str = "X25519:P-256:P-384";

const OKHTTP_SIGALGS: &str = concat!(
    "ecdsa_secp256r1_sha256:",
    "rsa_pss_rsae_sha256:",
    "rsa_pkcs1_sha256:",
    "ecdsa_secp384r1_sha384:",
    "rsa_pss_rsae_sha384:",
    "rsa_pkcs1_sha384:",
    "rsa_pss_rsae_sha512:",
    "rsa_pkcs1_sha512:",
    "rsa_pkcs1_sha1"
);

// Aligned with okhttp3.ConnectionSpec.APPROVED_CIPHER_SUITES intersected with Android Conscrypt
const OKHTTP_APPROVED_CIPHERS: &str = concat!(
    "TLS_AES_128_GCM_SHA256:",
    "TLS_AES_256_GCM_SHA384:",
    "TLS_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:",
    "TLS_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_RSA_WITH_AES_128_CBC_SHA:",
    "TLS_RSA_WITH_AES_256_CBC_SHA:",
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
);

// Android 14-16 Conscrypt default enabled ciphers intersected with OkHttp MODERN_TLS (ECDHE only)
const CONSCRYPT_STRICT_CIPHERS: &str = concat!(
    "TLS_AES_128_GCM_SHA256:",
    "TLS_AES_256_GCM_SHA384:",
    "TLS_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"
);

// Exact Pixel 6 (Android 16 BP4A.251205.006) + Shopee 3.86.40 unproxied pcap cipher list (15 suites, no 3DES)
const OKHTTP_ANDROID16_CIPHERS: &str = concat!(
    "TLS_AES_128_GCM_SHA256:",
    "TLS_AES_256_GCM_SHA384:",
    "TLS_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:",
    "TLS_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_RSA_WITH_AES_128_CBC_SHA:",
    "TLS_RSA_WITH_AES_256_CBC_SHA"
);

fn build_okhttp_http2_options() -> Http2Options {
    // Derived directly from okhttp3/internal/http2/Http2Connection.java & Http2Codec.java:
    // - SETTINGS: ONLY InitialWindowSize = 16777216 (ID 4 -> 16777216)
    // - Connection WINDOW_UPDATE: 16777216 - 65535 = 16711681
    // - Pseudo-header order: :method, :path, :authority, :scheme (m,p,a,s)
    Http2Options::builder()
        .initial_window_size(16_777_216)
        .initial_connection_window_size(16_777_216)
        .headers_pseudo_order(
            PseudoOrder::builder()
                .extend([
                    PseudoId::Method,
                    PseudoId::Path,
                    PseudoId::Authority,
                    PseudoId::Scheme,
                ])
                .build(),
        )
        .build()
}

fn build_okhttp_emulation(
    group_name: &'static str,
    ocsp_stapling: bool,
    cipher_list: &'static str,
    http2_mode: Option<bool>,
    permute_override: Option<bool>,
) -> Emulation {
    let alpn: &'static [AlpnProtocol] = match http2_mode {
        Some(false) => &[AlpnProtocol::HTTP1],
        Some(true) => &[AlpnProtocol::HTTP2],
        None => &[AlpnProtocol::HTTP2, AlpnProtocol::HTTP1],
    };

    let tls_opts = TlsOptions::builder()
        .alpn_protocols(alpn.iter().copied())
        .session_ticket(true)
        .pre_shared_key(true)
        .renegotiation(true)
        .grease_enabled(false)
        .permute_extensions(permute_override.unwrap_or(false))
        .enable_ocsp_stapling(ocsp_stapling)
        .enable_signed_cert_timestamps(false)
        .curves_list(OKHTTP_CURVES)
        .sigalgs_list(OKHTTP_SIGALGS)
        .preserve_tls13_cipher_list(true)
        .cipher_list(cipher_list)
        .min_tls_version(TlsVersion::TLS_1_2)
        .max_tls_version(TlsVersion::TLS_1_3)
        .aes_hw_override(true)
        .build();

    let mut builder = Emulation::builder().tls_options(tls_opts);

    if !matches!(http2_mode, Some(false)) {
        builder = builder.http2_options(build_okhttp_http2_options());
    }

    builder.build(Group::new(group_name))
}
