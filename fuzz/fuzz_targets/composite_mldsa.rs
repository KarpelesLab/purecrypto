//! Fuzz the composite ML-DSA (RFC 10073) decoders: the private key (raw
//! `mldsaSeed || tradSK` and PKCS#8), the public key (`mldsaPK || tradPK`
//! and SPKI) and the signature (`mldsaSig || tradSig`), for all ten
//! parameter sets.
//!
//! Both halves are concatenated without a length field, and the ML-DSA half
//! is a fixed 1.3 to 4.6 KiB. Random input hardly ever gets past it to the
//! traditional half, which has the real parsers (SEC1 points, the strict
//! RFC 5915 `ECPrivateKey`, DER ECDSA signatures). So besides the raw form,
//! the harness prepends a genuine ML-DSA half to the input.
//!
//! Input layout: `algorithm, view, body...`. In the views that fuzz the
//! traditional half alone, `view & 0x80` makes the body a patch for the
//! genuine half instead of its replacement: a fuzzer does not find a point
//! on the curve, or the one accepted `ECPrivateKey` shape, by itself.
//!
//! Asserted beyond "no panic":
//!
//! * an accepted key re-encodes to the bytes it was parsed from, and
//!   survives its PKCS#8 / SPKI round trip;
//! * a signature that verifies carries the genuine ML-DSA half, and for the
//!   EdDSA combinations is the genuine signature (both schemes are strongly
//!   unforgeable; ECDSA accepts the `n - s` twin): a forged half must sink
//!   the whole, which is the point of a composite.

#![no_main]
use libfuzzer_sys::fuzz_target;
use purecrypto::hash::Sha256;
use purecrypto::mldsa::composite::{CompositeAlgorithm, CompositePrivateKey, CompositePublicKey};
use purecrypto::rng::HmacDrbg;
use std::sync::OnceLock;

const MESSAGE: &[u8] = b"composite fuzz message";
const CONTEXT: &[u8] = b"ctx";
/// The ML-DSA half of a private key is the 32-byte seed.
const SEED_LEN: usize = 32;
/// Larger than any composite signature (4627 + 139 bytes).
const MAX_INPUT: usize = 8192;

struct Pinned {
    private_bytes: Vec<u8>,
    public: CompositePublicKey,
    public_bytes: Vec<u8>,
    signature: Vec<u8>,
    /// Length of the ML-DSA half of the public key and of the signature
    /// (FIPS 204 Table 2).
    pk_split: usize,
    sig_split: usize,
}

/// A genuine key and signature per algorithm, built on first use.
fn pinned(index: usize) -> &'static Pinned {
    static PINNED: [OnceLock<Pinned>; CompositeAlgorithm::ALL.len()] =
        [const { OnceLock::new() }; CompositeAlgorithm::ALL.len()];
    PINNED[index].get_or_init(|| {
        let alg = CompositeAlgorithm::ALL[index];
        let mut rng = HmacDrbg::<Sha256>::new(b"composite-mldsa-fuzz-key", alg.label(), &[]);
        let key = CompositePrivateKey::generate(alg, &mut rng);
        let signature = key.sign_deterministic(MESSAGE, CONTEXT).unwrap();
        let public = key.public_key();
        public.verify(MESSAGE, CONTEXT, &signature).unwrap();
        let (pk_split, sig_split) = match alg.mldsa_level() {
            44 => (1312, 2420),
            65 => (1952, 3309),
            87 => (2592, 4627),
            other => panic!("unknown ML-DSA level {other}"),
        };
        Pinned {
            private_bytes: key.to_bytes().to_vec(),
            public_bytes: public.to_bytes(),
            public,
            signature,
            pk_split,
            sig_split,
        }
    })
}

/// `genuine[..split]` followed by the traditional half: the body itself, or
/// with `patch` the genuine half with up to three bytes changed (`count`,
/// then position and XOR value each) and the rest of the body appended.
fn graft(genuine: &[u8], split: usize, patch: bool, body: &[u8]) -> Vec<u8> {
    let (head, half) = genuine.split_at(split);
    let (Some((&count, mut rest)), true) = (body.split_first(), patch) else {
        return [head, body].concat();
    };
    let mut half = half.to_vec();
    for _ in 0..count % 4 {
        let [pos, xor, tail @ ..] = rest else {
            break;
        };
        let len = half.len();
        half[usize::from(*pos) % len] ^= xor;
        rest = tail;
    }
    [head, &half, rest].concat()
}

fn private_key(alg: CompositeAlgorithm, bytes: &[u8]) {
    let Ok(key) = CompositePrivateKey::from_bytes(alg, bytes) else {
        return;
    };
    assert_eq!(&key.to_bytes()[..], bytes);
    let again = CompositePrivateKey::from_pkcs8_der(&key.to_pkcs8_der()).expect("own PKCS#8");
    assert_eq!(again.algorithm(), alg);
    assert_eq!(&again.to_bytes()[..], bytes);
    let _ = key.public_key().to_bytes();
}

fn public_key(alg: CompositeAlgorithm, bytes: &[u8], signature: &[u8]) {
    let Ok(key) = CompositePublicKey::from_bytes(alg, bytes) else {
        return;
    };
    assert_eq!(key.to_bytes(), bytes);
    let again = CompositePublicKey::from_spki_der(&key.to_spki_der()).expect("own SPKI");
    assert_eq!(again, key);
    let _ = key.verify(MESSAGE, CONTEXT, signature);
}

fn signature(p: &Pinned, signature: &[u8]) {
    if p.public.verify(MESSAGE, CONTEXT, signature).is_ok() {
        assert_eq!(
            signature[..p.sig_split],
            p.signature[..p.sig_split],
            "forged ML-DSA half accepted"
        );
        if p.public.algorithm().ecdsa_curve().is_none() {
            assert_eq!(signature, p.signature, "forged EdDSA half accepted");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let [selector, view, body @ ..] = data else {
        return;
    };
    let index = usize::from(*selector) % CompositeAlgorithm::ALL.len();
    let alg = CompositeAlgorithm::ALL[index];
    let p = pinned(index);
    let patch = view & 0x80 != 0;
    match (view & 0x7f) % 7 {
        // Private keys: PKCS#8 (names its own algorithm), raw, and the
        // traditional half alone.
        0 => {
            if let Ok(key) = CompositePrivateKey::from_pkcs8_der(body) {
                private_key(key.algorithm(), &key.to_bytes());
            }
        }
        1 => private_key(alg, body),
        2 => private_key(alg, &graft(&p.private_bytes, SEED_LEN, patch, body)),
        // Public keys: raw, and the traditional half alone.
        3 => public_key(alg, body, &p.signature),
        4 => public_key(
            alg,
            &graft(&p.public_bytes, p.pk_split, patch, body),
            &p.signature,
        ),
        // Signatures: the traditional half alone, and the ML-DSA half
        // overwritten from its end, where the hint encoding sits.
        5 => signature(p, &graft(&p.signature, p.sig_split, patch, body)),
        _ => {
            let mut sig = p.signature.clone();
            let n = body.len().min(p.sig_split);
            sig[p.sig_split - n..p.sig_split].copy_from_slice(&body[..n]);
            signature(p, &sig);
        }
    }
});
