//! The curve constants of every supported parameter set.
//!
//! Sources (each value cross-checked by an independent script: `p` and `q`
//! prime, `P` on the curve, `[q]P = O`, `m = h·q`, and for the twisted
//! Edwards sets the RFC 7836 §5.2 map `(u, v) ↦ (x, y)` and the
//! `(e, d) ↦ (a, b)` relation; the map is re-checked by this module's
//! tests):
//!
//! * the CryptoPro / 2001 test sets: RFC 4357 §11.4
//!   (`GostR3410-2001-ParamSetParameters.bin`);
//! * the TC26 sets: RFC 7836 Appendix A.1 / A.2;
//! * the 512-bit test curve: RFC 9215 Appendix E (GOST R 34.10-2012
//!   Annex A.2).

use super::TwistedEdwardsForm;
use crate::bignum::Uint;
use crate::ec::uint_from_be_hex;
use crate::ec::weierstrass::{CurveParams, Engine};

/// One GOST curve: the engine plus the cofactor `h = m / q` (VKO multiplies
/// by it; public-key import checks subgroup membership when `h != 1`).
pub(super) struct GostCurve<const L: usize> {
    pub(super) engine: Engine<L>,
    pub(super) cofactor: u64,
}

/// Declares the [`CurveParams`] marker of one parameter set and the
/// `static` [`GostCurve`] built from it.
macro_rules! gost_curve {
    (
        $(#[$meta:meta])*
        $name:ident, $curve:ident, $limbs:literal, cofactor = $h:literal,
        p = $p:expr, a = $a:expr, b = $b:expr, gx = $gx:expr, gy = $gy:expr, q = $q:expr $(,)?
    ) => {
        $(#[$meta])*
        pub(super) struct $name;
        impl CurveParams<$limbs> for $name {
            const P: Uint<$limbs> = uint_from_be_hex($p);
            const A: Uint<$limbs> = uint_from_be_hex($a);
            const B: Uint<$limbs> = uint_from_be_hex($b);
            const GX: Uint<$limbs> = uint_from_be_hex($gx);
            const GY: Uint<$limbs> = uint_from_be_hex($gy);
            const N: Uint<$limbs> = uint_from_be_hex($q);
        }
        $(#[$meta])*
        pub(super) static $curve: GostCurve<$limbs> = GostCurve {
            engine: Engine::new::<$name>(),
            cofactor: $h,
        };
    };
}

/// Decodes a big-endian hex constant of exactly `2·N` digits (compile time).
const fn hex_bytes<const N: usize>(hex: &str) -> [u8; N] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("hex_bytes: bad digit"),
        }
    }
    let h = hex.as_bytes();
    assert!(h.len() == 2 * N, "hex_bytes: wrong length");
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = (nibble(h[2 * i]) << 4) | nibble(h[2 * i + 1]);
        i += 1;
    }
    out
}

gost_curve!(
    /// GOST R 34.10-2012 Annex A.1 / RFC 7091 §7.1 test curve (`id-GostR3410-2001-TestParamSet`).
    Test256Params,
    TEST_256,
    4,
    cofactor = 1,
    p = "8000000000000000000000000000000000000000000000000000000000000431",
    a = "0000000000000000000000000000000000000000000000000000000000000007",
    b = "5fbff498aa938ce739b8e022fbafef40563f6e6a3472fc2a514c0ce9dae23b7e",
    gx = "0000000000000000000000000000000000000000000000000000000000000002",
    gy = "08e2a8a0e65147d4bd6316030e16d19c85c97f0a9ca267122b96abbcea7e8fc8",
    q = "8000000000000000000000000000000150fe8a1892976154c59cfc193accf5b3",
);
gost_curve!(
    /// `id-tc26-gost-3410-2012-256-paramSetA` (RFC 7836 Annex A.2; twisted Edwards, cofactor 4).
    Tc26A256Params,
    TC26_256_A,
    4,
    cofactor = 4,
    p = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97",
    a = "c2173f1513981673af4892c23035a27ce25e2013bf95aa33b22c656f277e7335",
    b = "295f9bae7428ed9ccc20e7c359a9d41a22fccd9108e17bf7ba9337a6f8ae9513",
    gx = "91e38443a5e82c0d880923425712b2bb658b9196932e02c78b2582fe742daa28",
    gy = "32879423ab1a0375895786c4bb46e9565fde0b5344766740af268adb32322e5c",
    q = "400000000000000000000000000000000fd8cddfc87b6635c115af556c360c67",
);
gost_curve!(
    /// `id-GostR3410-2001-CryptoPro-A-ParamSet` = XchA = TC26 256 paramSetB (RFC 4357 §11.4).
    CryptoProAParams,
    CRYPTOPRO_A,
    4,
    cofactor = 1,
    p = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97",
    a = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd94",
    b = "00000000000000000000000000000000000000000000000000000000000000a6",
    gx = "0000000000000000000000000000000000000000000000000000000000000001",
    gy = "8d91e471e0989cda27df505a453f2b7635294f2ddf23e3b122acc99c9e9f1e14",
    q = "ffffffffffffffffffffffffffffffff6c611070995ad10045841b09b761b893",
);
gost_curve!(
    /// `id-GostR3410-2001-CryptoPro-B-ParamSet` = TC26 256 paramSetC (RFC 4357 §11.4).
    CryptoProBParams,
    CRYPTOPRO_B,
    4,
    cofactor = 1,
    p = "8000000000000000000000000000000000000000000000000000000000000c99",
    a = "8000000000000000000000000000000000000000000000000000000000000c96",
    b = "3e1af419a269a5f866a7d3c25c3df80ae979259373ff2b182f49d4ce7e1bbc8b",
    gx = "0000000000000000000000000000000000000000000000000000000000000001",
    gy = "3fa8124359f96680b83d1c3eb2c070e5c545c9858d03ecfb744bf8d717717efc",
    q = "800000000000000000000000000000015f700cfff1a624e5e497161bcc8a198f",
);
gost_curve!(
    /// `id-GostR3410-2001-CryptoPro-C-ParamSet` = XchB = TC26 256 paramSetD (RFC 4357 §11.4).
    CryptoProCParams,
    CRYPTOPRO_C,
    4,
    cofactor = 1,
    p = "9b9f605f5a858107ab1ec85e6b41c8aacf846e86789051d37998f7b9022d759b",
    a = "9b9f605f5a858107ab1ec85e6b41c8aacf846e86789051d37998f7b9022d7598",
    b = "000000000000000000000000000000000000000000000000000000000000805a",
    gx = "0000000000000000000000000000000000000000000000000000000000000000",
    gy = "41ece55743711a8c3cbf3783cd08c0ee4d4dc440d4641a8f366e550dfdb3bb67",
    q = "9b9f605f5a858107ab1ec85e6b41c8aa582ca3511eddfb74f02f3a6598980bb9",
);
gost_curve!(
    /// GOST R 34.10-2012 Annex A.2 / RFC 9215 Appendix E test curve (`id-tc26-gost-3410-2012-512-paramSetTest`).
    Test512Params,
    TEST_512,
    8,
    cofactor = 1,
    p = concat!(
        "4531acd1fe0023c7550d267b6b2fee80922b14b2ffb90f04d4eb7c09b5d2d15d",
        "f1d852741af4704a0458047e80e4546d35b8336fac224dd81664bbf528be6373",
    ),
    a = concat!(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000007",
    ),
    b = concat!(
        "1cff0806a31116da29d8cfa54e57eb748bc5f377e49400fdd788b649eca1ac43",
        "61834013b2ad7322480a89ca58e0cf74bc9e540c2add6897fad0a3084f302adc",
    ),
    gx = concat!(
        "24d19cc64572ee30f396bf6ebbfd7a6c5213b3b3d7057cc825f91093a68cd762",
        "fd60611262cd838dc6b60aa7eee804e28bc849977fac33b4b530f1b120248a9a",
    ),
    gy = concat!(
        "2bb312a43bd2ce6e0d020613c857acddcfbf061e91e5f2c3f32447c259f39b2c",
        "83ab156d77f1496bf7eb3351e1ee4e43dc1a18b91b24640b6dbb92cb1add371e",
    ),
    q = concat!(
        "4531acd1fe0023c7550d267b6b2fee80922b14b2ffb90f04d4eb7c09b5d2d15d",
        "a82f2d7ecb1dbac719905c5eecc423f1d86e25edbe23c595d644aaf187e6e6df",
    ),
);
gost_curve!(
    /// `id-tc26-gost-3410-12-512-paramSetA` (RFC 7836 Annex A.1).
    Tc26A512Params,
    TC26_512_A,
    8,
    cofactor = 1,
    p = concat!(
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc7",
    ),
    a = concat!(
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc4",
    ),
    b = concat!(
        "e8c2505dedfc86ddc1bd0b2b6667f1da34b82574761cb0e879bd081cfd0b6265",
        "ee3cb090f30d27614cb4574010da90dd862ef9d4ebee4761503190785a71c760",
    ),
    gx = concat!(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000003",
    ),
    gy = concat!(
        "7503cfe87a836ae3a61b8816e25450e6ce5e1c93acf1abc1778064fdcbefa921",
        "df1626be4fd036e93d75e6a50e3a41e98028fe5fc235f5b889a589cb5215f2a4",
    ),
    q = concat!(
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "27e69532f48d89116ff22b8d4e0560609b4b38abfad2b85dcacdb1411f10b275",
    ),
);
gost_curve!(
    /// `id-tc26-gost-3410-12-512-paramSetB` (RFC 7836 Annex A.1).
    Tc26B512Params,
    TC26_512_B,
    8,
    cofactor = 1,
    p = concat!(
        "8000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000006f",
    ),
    a = concat!(
        "8000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000006c",
    ),
    b = concat!(
        "687d1b459dc841457e3e06cf6f5e2517b97c7d614af138bcbf85dc806c4b289f",
        "3e965d2db1416d217f8b276fad1ab69c50f78bee1fa3106efb8ccbc7c5140116",
    ),
    gx = concat!(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000002",
    ),
    gy = concat!(
        "1a8f7eda389b094c2c071e3647a8940f3c123b697578c213be6dd9e6c8ec7335",
        "dcb228fd1edf4a39152cbcaaf8c0398828041055f94ceeec7e21340780fe41bd",
    ),
    q = concat!(
        "8000000000000000000000000000000000000000000000000000000000000001",
        "49a1ec142565a545acfdb77bd9d40cfa8b996712101bea0ec6346c54374f25bd",
    ),
);
gost_curve!(
    /// `id-tc26-gost-3410-2012-512-paramSetC` (RFC 7836 Annex A.2; twisted Edwards, cofactor 4).
    Tc26C512Params,
    TC26_512_C,
    8,
    cofactor = 4,
    p = concat!(
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc7",
    ),
    a = concat!(
        "dc9203e514a721875485a529d2c722fb187bc8980eb866644de41c68e1430645",
        "46e861c0e2c9edd92ade71f46fcf50ff2ad97f951fda9f2a2eb6546f39689bd3",
    ),
    b = concat!(
        "b4c4ee28cebc6c2c8ac12952cf37f16ac7efb6a9f69f4b57ffda2e4f0de5ade0",
        "38cbc2fff719d2c18de0284b8bfef3b52b8cc7a5f5bf0a3c8d2319a5312557e1",
    ),
    gx = concat!(
        "e2e31edfc23de7bdebe241ce593ef5de2295b7a9cbaef021d385f7074cea043a",
        "a27272a7ae602bf2a7b9033db9ed3610c6fb85487eae97aac5bc7928c1950148",
    ),
    gy = concat!(
        "f5ce40d95b5eb899abbccff5911cb8577939804d6527378b8c108c3d2090ff9b",
        "e18e2d33e3021ed2ef32d85822423b6304f726aa854bae07d0396e9a9addc40f",
    ),
    q = concat!(
        "3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "c98cdba46506ab004c33a9ff5147502cc8eda9e7a769a12694623cef47f023ed",
    ),
);
pub(super) const TC26_256_A_EDWARDS: TwistedEdwardsForm<32> = TwistedEdwardsForm {
    e: hex_bytes("0000000000000000000000000000000000000000000000000000000000000001"),
    d: hex_bytes("0605f6b7c183fa81578bc39cfad518132b9df62897009af7e522c32d6dc7bffb"),
    u: hex_bytes("000000000000000000000000000000000000000000000000000000000000000d"),
    v: hex_bytes("60ca1e32aa475b348488c38fab07649ce7ef8dbe87f22e81f92b2592dba300e7"),
};
pub(super) const TC26_512_C_EDWARDS: TwistedEdwardsForm<64> = TwistedEdwardsForm {
    e: hex_bytes(concat!(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000001",
    )),
    d: hex_bytes(concat!(
        "9e4f5d8c017d8d9f13a5cf3cdf5bfe4dab402d54198e31ebde28a0621050439c",
        "a6b39e0a515c06b304e2ce43e79e369e91a0cfc2bc2a22b4ca302dbb33ee7550",
    )),
    u: hex_bytes(concat!(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000012",
    )),
    v: hex_bytes(concat!(
        "469af79d1fb1f5e16b99592b77a01e2a0fdfb0d01794368d9a56117f7b386695",
        "22dd4b650cf789eebf068c5d139732f0905622c04b2baae7600303ee73001a3d",
    )),
};
