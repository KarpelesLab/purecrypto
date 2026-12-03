//! Key agreement for the groups whose handling is shared by the TLS 1.3,
//! DTLS 1.3 and QUIC engines: secp521r1 ECDHE (RFC 8446 §4.2.8.2) and the
//! two NIST-curve ML-KEM hybrids of RFC 10024, SecP256r1MLKEM768 and
//! SecP384r1MLKEM1024, and the RFC 7919 finite-field groups ffdhe2048 …
//! ffdhe8192 (RFC 8446 §4.2.8.1: `Y` left-padded to the width of `p`,
//! `1 < Y < p − 1`, and a shared secret that keeps its leading zeros,
//! §7.4.1).
//!
//! # Wire layouts (RFC 10024 §4)
//!
//! | group              | client share                  | server share                  | shared secret          |
//! |--------------------|-------------------------------|-------------------------------|------------------------|
//! | SecP256r1MLKEM768  | P-256 point (65) ‖ ek (1184)  | P-256 point (65) ‖ ct (1088)  | ECDH x (32) ‖ K (32)   |
//! | SecP384r1MLKEM1024 | P-384 point (97) ‖ ek (1568)  | P-384 point (97) ‖ ct (1568)  | ECDH x (48) ‖ K (32)   |
//!
//! Both put the **ECDH part first**, in the share and in the shared secret
//! — the opposite of X25519MLKEM768, whose ML-KEM part leads "for
//! historical reasons" (§4.1). The order matters beyond interoperability:
//! §5 places the FIPS-approved scheme first so the concatenation is an
//! SP 800-56C two-secret derivation.
//!
//! # Validation
//!
//! Every peer-supplied value is checked before it is used, and every
//! failure is `illegal_parameter` (RFC 10024 §4.2 / §4.3):
//!
//! * the share has exactly the length the group fixes;
//! * the EC point is in the *uncompressed* form (RFC 8446 §4.2.8.2 —
//!   `legacy_form = 4`; TLS 1.3 has no point-format negotiation, so a
//!   compressed point is malformed even though SEC1 can decode it), both
//!   coordinates are field elements, and the point is on the curve. The
//!   point at infinity has no uncompressed encoding, and the NIST curves
//!   have cofactor 1, so an on-curve point is in the prime-order group;
//! * the ML-KEM encapsulation key passes the FIPS 203 §7.2 modulus check
//!   (every coefficient in `[0, q)`).
//!
//! An ML-KEM ciphertext of the right length cannot be "invalid": FIPS 203
//! decapsulation rejects implicitly, returning a pseudorandom secret the
//! peer does not know, and the handshake then dies at the first protected
//! record instead of at the key share.
//!
//! The secret scalar only ever meets the constant-time fixed-window
//! multiplication of [`crate::ec`]'s Weierstrass arithmetic, and ML-KEM
//! decapsulation is constant-time by construction; every transient copy of
//! a shared secret is wiped here, leaving the [`Secret`] the caller gets.

use super::Secret;
use crate::dh::{self, DhGroup, DhPrivateKey, DhPublicKey, SharedSecret};
use crate::ec::{BoxedEcdhPrivateKey, BoxedEcdsaPublicKey, CurveId};
use crate::hash::Sha512;
use crate::mlkem::{
    MlKem768Ciphertext, MlKem768DecapsKey, MlKem768EncapsKey, MlKem1024Ciphertext,
    MlKem1024DecapsKey, MlKem1024EncapsKey,
};
use crate::rng::HmacDrbg;
use crate::rng::RngCore;
use crate::tls::Error;
use crate::tls::codec::NamedGroup;
use crate::tls::conn::wipe;
use alloc::vec::Vec;

/// Length of an uncompressed SEC1 point on `curve`: `0x04 ‖ X ‖ Y`.
fn point_len(curve: CurveId) -> usize {
    1 + 2 * curve.field_len()
}

/// Parses a peer's ECDHE share as an uncompressed point on `curve`
/// (RFC 8446 §4.2.8.2), validating it as described in the module docs.
pub(crate) fn peer_point(curve: CurveId, bytes: &[u8]) -> Result<BoxedEcdsaPublicKey, Error> {
    // `from_sec1` also decodes the compressed forms (`0x02`/`0x03`), which
    // TLS 1.3 does not allow: pin the form and the length first.
    if bytes.len() != point_len(curve) || bytes[0] != 0x04 {
        return Err(Error::IllegalParameter);
    }
    BoxedEcdsaPublicKey::from_sec1(curve, bytes).map_err(|_| Error::IllegalParameter)
}

/// `sk · peer`: the x-coordinate of the shared point, `field_len` bytes
/// (RFC 8446 §7.4.2). The caller owns — and wipes — the returned buffer.
fn ecdh(sk: &BoxedEcdhPrivateKey, peer: &BoxedEcdsaPublicKey) -> Result<Vec<u8>, Error> {
    // Only the identity fails here, which a validated point on a
    // prime-order curve and a scalar in `[1, n-1]` cannot produce.
    sk.diffie_hellman(peer).map_err(|_| Error::IllegalParameter)
}

/// `ecdh ‖ mlkem` as a [`Secret`], wiping both inputs.
fn combine(mut ecdh_ss: Vec<u8>, mut ml_ss: [u8; 32]) -> Secret {
    // 48 (P-384) + 32 is the longest shared secret of any group.
    let mut combined = [0u8; 80];
    let n = ecdh_ss.len() + ml_ss.len();
    combined[..ecdh_ss.len()].copy_from_slice(&ecdh_ss);
    combined[ecdh_ss.len()..n].copy_from_slice(&ml_ss);
    let secret = Secret::new(&combined[..n]);
    wipe(&mut combined);
    wipe(&mut ecdh_ss);
    wipe(&mut ml_ss);
    secret
}

/// Client side of a plain ECDHE group served by the boxed curves
/// (secp521r1): the shared secret with the server's share.
pub(crate) fn ecdhe_client(sk: &BoxedEcdhPrivateKey, server_share: &[u8]) -> Result<Secret, Error> {
    let peer = peer_point(sk.curve(), server_share)?;
    let mut shared = ecdh(sk, &peer)?;
    let secret = Secret::new(&shared);
    wipe(&mut shared);
    Ok(secret)
}

/// Server side of a plain ECDHE group served by the boxed curves
/// (secp521r1): validates the client's share, draws an ephemeral key and
/// returns `(server share, shared secret)`.
pub(crate) fn ecdhe_server<R: RngCore>(
    curve: CurveId,
    rng: &mut R,
    client_share: &[u8],
) -> Result<(Vec<u8>, Secret), Error> {
    // Validate before generating anything: a hostile share costs a curve
    // check, not a key generation.
    let peer = peer_point(curve, client_share)?;
    let sk = BoxedEcdhPrivateKey::generate(curve, rng);
    let mut shared = ecdh(&sk, &peer)?;
    let secret = Secret::new(&shared);
    wipe(&mut shared);
    Ok((sk.public_key().to_sec1(), secret))
}

/// A (possibly hybrid) key-exchange output on its way into the key
/// schedule: inline for the elliptic-curve and ML-KEM groups (at most 80
/// bytes), heap-held for RFC 7919 FFDHE, whose `Z` is as wide as `p` (256
/// to 1024 bytes). Both wipe themselves on drop.
pub(crate) enum KexSecret {
    /// An (EC)DHE or hybrid shared secret.
    Inline(Secret),
    /// An FFDHE shared secret, left-padded to the width of `p`.
    Ffdhe(SharedSecret),
}

impl KexSecret {
    /// The shared secret as fed to HKDF-Extract (RFC 8446 §7.1).
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            KexSecret::Inline(s) => s.as_slice(),
            KexSecret::Ffdhe(s) => s.as_bytes(),
        }
    }
}

impl From<Secret> for KexSecret {
    fn from(s: Secret) -> Self {
        KexSecret::Inline(s)
    }
}

/// The RFC 7919 group behind an FFDHE `NamedGroup` codepoint
/// (0x0100–0x0104), or `None` for any other group.
pub(crate) fn ffdhe_group(group: NamedGroup) -> Option<DhGroup> {
    Some(match group {
        NamedGroup::FFDHE2048 => dh::ffdhe2048(),
        NamedGroup::FFDHE3072 => dh::ffdhe3072(),
        NamedGroup::FFDHE4096 => dh::ffdhe4096(),
        NamedGroup::FFDHE6144 => dh::ffdhe6144(),
        NamedGroup::FFDHE8192 => dh::ffdhe8192(),
        _ => return None,
    })
}

/// Whether `group` is one of the RFC 7919 FFDHE groups.
pub(crate) fn is_ffdhe(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::FFDHE2048
            | NamedGroup::FFDHE3072
            | NamedGroup::FFDHE4096
            | NamedGroup::FFDHE6144
            | NamedGroup::FFDHE8192
    )
}

/// An ephemeral FFDHE private key on `group`, drawn from an HMAC-DRBG
/// seeded with `seed` and personalised with the group's codepoint — so one
/// 32-byte seed drawn up front gives an independent exponent per group,
/// and a HelloRetryRequest (a path with no RNG) can still produce the key.
/// The exponent has the group's short-exponent width (RFC 7919 §5.2,
/// Appendix A floors).
pub(crate) fn ffdhe_key(group: NamedGroup, seed: &[u8; 32]) -> Option<DhPrivateKey> {
    let dh_group = ffdhe_group(group)?;
    let mut drbg = HmacDrbg::<Sha512>::new(seed, &group.0.to_be_bytes(), b"tls13-ffdhe");
    Some(DhPrivateKey::generate(dh_group, &mut drbg))
}

/// The `key_exchange` value of an FFDHE share: `Y` big-endian, left-padded
/// to the byte length of `p` (RFC 8446 §4.2.8.1).
pub(crate) fn ffdhe_share(sk: &DhPrivateKey) -> Vec<u8> {
    sk.public_key().to_bytes()
}

/// Parses a peer's FFDHE share: exactly as long as `p` (RFC 8446 §4.2.8.1
/// fixes the padded width) and `1 < Y < p − 1` (RFC 8446 §4.2.8.1, RFC 7919
/// §5.1). The groups are safe primes, so that range check is the whole
/// subgroup validation (NIST SP 800-56A Rev 3 §5.6.2.3.1).
fn ffdhe_peer(group: &DhGroup, bytes: &[u8]) -> Result<DhPublicKey, Error> {
    if bytes.len() != group.byte_size() {
        return Err(Error::IllegalParameter);
    }
    DhPublicKey::from_bytes(group.clone(), bytes).map_err(|_| Error::IllegalParameter)
}

/// Client side of an RFC 7919 FFDHE group: the shared secret with the
/// server's share, at the full width of `p` — TLS 1.3 keeps the leading
/// zero bytes (RFC 8446 §7.4.1).
pub(crate) fn ffdhe_client(sk: &DhPrivateKey, server_share: &[u8]) -> Result<KexSecret, Error> {
    let peer = ffdhe_peer(sk.group(), server_share)?;
    let z = sk
        .shared_secret(&peer)
        .map_err(|_| Error::IllegalParameter)?;
    Ok(KexSecret::Ffdhe(z))
}

/// Server side of an RFC 7919 FFDHE group: validates the client's share,
/// draws an ephemeral key and returns `(server share, shared secret)`.
pub(crate) fn ffdhe_server<R: RngCore>(
    group: NamedGroup,
    rng: &mut R,
    client_share: &[u8],
) -> Result<(Vec<u8>, KexSecret), Error> {
    let dh_group = ffdhe_group(group).ok_or(Error::HandshakeFailure)?;
    // Validate before generating anything: a hostile share costs a length
    // and range check, not a modular exponentiation.
    let peer = ffdhe_peer(&dh_group, client_share)?;
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let sk = ffdhe_key(group, &seed).ok_or(Error::HandshakeFailure)?;
    wipe(&mut seed);
    let z = sk
        .shared_secret(&peer)
        .map_err(|_| Error::IllegalParameter)?;
    Ok((ffdhe_share(&sk), KexSecret::Ffdhe(z)))
}

/// Emits the client and server halves of one ECDH + ML-KEM hybrid.
macro_rules! ecdh_mlkem_hybrid {
    (
        $curve:expr, $dk:ident, $ek:ident, $ct:ident,
        $client_share:ident, $client:ident, $server:ident, $name:literal
    ) => {
        #[doc = concat!("The client's `key_exchange` for ", $name, ": the uncompressed")]
        /// ECDH point followed by the ML-KEM encapsulation key (RFC 10024
        /// §4.1).
        pub(crate) fn $client_share(ec: &BoxedEcdhPrivateKey, dk: &$dk) -> Vec<u8> {
            debug_assert_eq!(ec.curve(), $curve);
            let mut share = ec.public_key().to_sec1();
            share.extend_from_slice(&dk.encapsulation_key().to_bytes());
            share
        }

        #[doc = concat!("Client side of ", $name, ": splits the server's share into")]
        /// the ECDH point and the ML-KEM ciphertext (RFC 10024 §4.2),
        /// and returns the ECDH secret followed by the decapsulated one
        /// (§4.3).
        pub(crate) fn $client(
            ec: &BoxedEcdhPrivateKey,
            dk: &$dk,
            server_share: &[u8],
        ) -> Result<Secret, Error> {
            let plen = point_len($curve);
            // RFC 10024 §4.2: a ciphertext (hence share) length that does
            // not match the group is `illegal_parameter`.
            if ec.curve() != $curve || server_share.len() != plen + $ct::BYTES {
                return Err(Error::IllegalParameter);
            }
            let (point, ct_bytes) = server_share.split_at(plen);
            let peer = peer_point($curve, point)?;
            let mut ct = [0u8; $ct::BYTES];
            ct.copy_from_slice(ct_bytes);
            let ecdh_ss = ecdh(ec, &peer)?;
            let ml_ss = dk.decapsulate(&$ct::from_bytes(ct));
            Ok(combine(ecdh_ss, ml_ss))
        }

        #[doc = concat!("Server side of ", $name, ": validates the client's point and")]
        /// encapsulation key (FIPS 203 §7.2), draws an ephemeral ECDH key
        /// and encapsulates. Returns `(server share, shared secret)`: the
        /// point followed by the ciphertext, and the ECDH secret followed
        /// by the ML-KEM one (RFC 10024 §4.2, §4.3).
        pub(crate) fn $server<R: RngCore>(
            rng: &mut R,
            client_share: &[u8],
        ) -> Result<(Vec<u8>, Secret), Error> {
            let plen = point_len($curve);
            if client_share.len() != plen + $ek::BYTES {
                return Err(Error::IllegalParameter);
            }
            let (point, ek_bytes) = client_share.split_at(plen);
            // Both halves are validated before any secret is drawn or any
            // operation runs on them. An encapsulation key with
            // off-modulus coefficients would otherwise let the client
            // probe the encapsulator's noise.
            let peer = peer_point($curve, point)?;
            let mut ek = [0u8; $ek::BYTES];
            ek.copy_from_slice(ek_bytes);
            let ek = $ek::from_bytes_validated(ek).map_err(|_| Error::IllegalParameter)?;

            let sk = BoxedEcdhPrivateKey::generate($curve, rng);
            let ecdh_ss = ecdh(&sk, &peer)?;
            let (ct, ml_ss) = ek.encapsulate(rng);

            let mut share = sk.public_key().to_sec1();
            share.extend_from_slice(&ct.to_bytes());
            Ok((share, combine(ecdh_ss, ml_ss)))
        }
    };
}

ecdh_mlkem_hybrid!(
    CurveId::P256,
    MlKem768DecapsKey,
    MlKem768EncapsKey,
    MlKem768Ciphertext,
    p256_mlkem768_client_share,
    p256_mlkem768_client,
    p256_mlkem768_server,
    "SecP256r1MLKEM768"
);

ecdh_mlkem_hybrid!(
    CurveId::P384,
    MlKem1024DecapsKey,
    MlKem1024EncapsKey,
    MlKem1024Ciphertext,
    p384_mlkem1024_client_share,
    p384_mlkem1024_client,
    p384_mlkem1024_server,
    "SecP384r1MLKEM1024"
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    fn rng(tag: &[u8]) -> HmacDrbg<Sha256> {
        HmacDrbg::<Sha256>::new(tag, b"kex-tests", &[])
    }

    fn assert_illegal<T>(r: Result<T, Error>) {
        match r {
            Err(Error::IllegalParameter) => {}
            Err(e) => panic!("expected IllegalParameter, got {e:?}"),
            Ok(_) => panic!("expected IllegalParameter, got Ok"),
        }
    }

    /// RFC 10024 §4: share sizes, the ECDH-first layout and the
    /// ECDH-first shared secret of SecP256r1MLKEM768, checked against the
    /// component primitives run independently.
    #[test]
    fn p256_mlkem768_layout_and_secret() {
        let mut r = rng(b"p256-768");
        let ec = BoxedEcdhPrivateKey::generate(CurveId::P256, &mut r);
        let (dk, ek) = MlKem768DecapsKey::generate(&mut r);

        let cshare = p256_mlkem768_client_share(&ec, &dk);
        assert_eq!(cshare.len(), 1249);
        assert_eq!(&cshare[..65], ec.public_key().to_sec1().as_slice());
        assert_eq!(&cshare[65..], ek.to_bytes().as_slice());

        let (sshare, s_secret) = p256_mlkem768_server(&mut r, &cshare).unwrap();
        assert_eq!(sshare.len(), 1153);
        assert_eq!(sshare[0], 0x04);
        let c_secret = p256_mlkem768_client(&ec, &dk, &sshare).unwrap();
        assert_eq!(c_secret.as_slice(), s_secret.as_slice());
        assert_eq!(c_secret.as_slice().len(), 64);

        // Independent recomputation: x(d·Q_server) ‖ Decaps(ct).
        let peer = BoxedEcdsaPublicKey::from_sec1(CurveId::P256, &sshare[..65]).unwrap();
        let x = ec.diffie_hellman(&peer).unwrap();
        let mut ct = [0u8; 1088];
        ct.copy_from_slice(&sshare[65..]);
        let k = dk.decapsulate(&MlKem768Ciphertext::from_bytes(ct));
        assert_eq!(&c_secret.as_slice()[..32], x.as_slice());
        assert_eq!(&c_secret.as_slice()[32..], &k[..]);
    }

    /// Same for SecP384r1MLKEM1024: 1665-byte shares both ways, 80-byte
    /// secret (48 ECDH ‖ 32 ML-KEM).
    #[test]
    fn p384_mlkem1024_layout_and_secret() {
        let mut r = rng(b"p384-1024");
        let ec = BoxedEcdhPrivateKey::generate(CurveId::P384, &mut r);
        let (dk, ek) = MlKem1024DecapsKey::generate(&mut r);

        let cshare = p384_mlkem1024_client_share(&ec, &dk);
        assert_eq!(cshare.len(), 1665);
        assert_eq!(&cshare[..97], ec.public_key().to_sec1().as_slice());
        assert_eq!(&cshare[97..], ek.to_bytes().as_slice());

        let (sshare, s_secret) = p384_mlkem1024_server(&mut r, &cshare).unwrap();
        assert_eq!(sshare.len(), 1665);
        let c_secret = p384_mlkem1024_client(&ec, &dk, &sshare).unwrap();
        assert_eq!(c_secret.as_slice(), s_secret.as_slice());
        assert_eq!(c_secret.as_slice().len(), 80);

        let peer = BoxedEcdsaPublicKey::from_sec1(CurveId::P384, &sshare[..97]).unwrap();
        let x = ec.diffie_hellman(&peer).unwrap();
        let mut ct = [0u8; 1568];
        ct.copy_from_slice(&sshare[97..]);
        let k = dk.decapsulate(&MlKem1024Ciphertext::from_bytes(ct));
        assert_eq!(&c_secret.as_slice()[..48], x.as_slice());
        assert_eq!(&c_secret.as_slice()[48..], &k[..]);
    }

    /// RFC 7919 / RFC 8446 §4.2.8.1: FFDHE shares are `Y` left-padded to
    /// the width of `p`, and the shared secret keeps that width (§7.4.1).
    /// The client's exponent is a pure function of the seed and the group.
    #[test]
    fn ffdhe2048_agrees_at_full_width() {
        let mut r = rng(b"ffdhe2048");
        let g = NamedGroup::FFDHE2048;
        let seed = [7u8; 32];
        let sk = ffdhe_key(g, &seed).unwrap();
        assert_eq!(sk.to_bytes(), ffdhe_key(g, &seed).unwrap().to_bytes());
        assert_ne!(
            sk.to_bytes()[..],
            ffdhe_key(NamedGroup::FFDHE3072, &seed).unwrap().to_bytes()[..256]
        );
        let cshare = ffdhe_share(&sk);
        assert_eq!(cshare.len(), 256);
        let (sshare, s_secret) = ffdhe_server(g, &mut r, &cshare).unwrap();
        assert_eq!(sshare.len(), 256);
        let c_secret = ffdhe_client(&sk, &sshare).unwrap();
        assert_eq!(c_secret.as_slice(), s_secret.as_slice());
        assert_eq!(c_secret.as_slice().len(), 256);
        assert!(ffdhe_key(NamedGroup::X25519, &seed).is_none());
        assert!(ffdhe_group(NamedGroup::SECP256R1).is_none());
        for (g, bits) in [
            (NamedGroup::FFDHE2048, 2048),
            (NamedGroup::FFDHE3072, 3072),
            (NamedGroup::FFDHE4096, 4096),
            (NamedGroup::FFDHE6144, 6144),
            (NamedGroup::FFDHE8192, 8192),
        ] {
            assert!(is_ffdhe(g));
            assert_eq!(ffdhe_group(g).unwrap().bit_size(), bits);
        }
    }

    /// Hostile FFDHE shares: wrong length (short, long, unpadded), and the
    /// values RFC 8446 §4.2.8.1 excludes (`Y ≤ 1`, `Y ≥ p − 1`).
    #[test]
    fn ffdhe_rejects_bad_shares() {
        let mut r = rng(b"ffdhe-bad");
        let g = NamedGroup::FFDHE2048;
        let p = ffdhe_group(g).unwrap().p().to_be_bytes(256);
        let sk = ffdhe_key(g, &[1u8; 32]).unwrap();
        let good = ffdhe_share(&sk);
        let p_minus = |k: u8| {
            let mut v = p.clone();
            v[255] -= k; // p ends in 0xff…ff: no borrow
            v
        };
        let mut cases: Vec<Vec<u8>> = alloc::vec![
            Vec::new(),
            good[1..].to_vec(),
            [&[0u8][..], &good].concat(),
            alloc::vec![0u8; 256],
            {
                let mut one = alloc::vec![0u8; 256];
                one[255] = 1;
                one
            },
            p_minus(1),
            p.clone(),
            alloc::vec![0xffu8; 256],
        ];
        // A 2047-bit value sent without its leading zero byte.
        let mut short_y = alloc::vec![0u8; 256];
        short_y[1] = 0x80;
        cases.push(short_y[1..].to_vec());
        for case in &cases {
            assert_illegal(ffdhe_client(&sk, case));
            assert_illegal(ffdhe_server(g, &mut r, case));
        }
        // The extremes of the valid range are accepted.
        let mut two = alloc::vec![0u8; 256];
        two[255] = 2;
        assert!(ffdhe_client(&sk, &two).is_ok());
        assert!(ffdhe_client(&sk, &p_minus(2)).is_ok());
        // A share on another group's width is refused before any
        // arithmetic.
        let sk3072 = ffdhe_key(NamedGroup::FFDHE3072, &[1u8; 32]).unwrap();
        assert_illegal(ffdhe_client(&sk3072, &good));
    }

    #[test]
    fn p521_ecdhe_agrees() {
        let mut r = rng(b"p521");
        let ec = BoxedEcdhPrivateKey::generate(CurveId::P521, &mut r);
        let cshare = ec.public_key().to_sec1();
        assert_eq!(cshare.len(), 133);
        let (sshare, s_secret) = ecdhe_server(CurveId::P521, &mut r, &cshare).unwrap();
        assert_eq!(sshare.len(), 133);
        let c_secret = ecdhe_client(&ec, &sshare).unwrap();
        assert_eq!(c_secret.as_slice(), s_secret.as_slice());
        // RFC 8446 §7.4.2: the x-coordinate at the full field width.
        assert_eq!(c_secret.as_slice().len(), 66);
    }

    /// Hostile EC shares: wrong length, all-zero, the compressed form, a
    /// coordinate that is not a field element, a point off the curve.
    #[test]
    fn rejects_bad_points() {
        let mut r = rng(b"bad-points");
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let ec = BoxedEcdhPrivateKey::generate(curve, &mut r);
            let good = ec.public_key().to_sec1();
            let flen = curve.field_len();

            let mut cases: Vec<Vec<u8>> = Vec::new();
            cases.push(Vec::new());
            cases.push(good[..good.len() - 1].to_vec());
            let mut long = good.clone();
            long.push(0);
            cases.push(long);
            // All-zero: no SEC1 tag at all (the identity's one-byte
            // encoding padded out, as a confused peer might send).
            cases.push(alloc::vec![0u8; good.len()]);
            // (0, 0) under the right tag is not on the curve (b != 0).
            let mut zero_xy = alloc::vec![0u8; good.len()];
            zero_xy[0] = 0x04;
            cases.push(zero_xy);
            // Compressed form of a valid point.
            let mut compressed = good[..1 + flen].to_vec();
            compressed[0] = 0x02 | (good[good.len() - 1] & 1);
            cases.push(compressed);
            // Compressed tag at the uncompressed length.
            let mut tagged = good.clone();
            tagged[0] = 0x02;
            cases.push(tagged);
            // x = 2^(8·flen) − 1 ≥ p.
            let mut big_x = good.clone();
            big_x[1..1 + flen].fill(0xff);
            cases.push(big_x);
            // Off the curve: y + 1 (mod 256 in the last byte).
            let mut off = good.clone();
            let last = off.len() - 1;
            off[last] ^= 1;
            cases.push(off);

            for case in &cases {
                assert_illegal(ecdhe_client(&ec, case));
                assert_illegal(ecdhe_server(curve, &mut r, case));
            }
        }
    }

    /// Hostile hybrid shares on the server: each half is validated, and a
    /// bad half fails the whole share whatever the other one holds.
    #[test]
    fn hybrid_server_rejects_bad_shares() {
        let mut r = rng(b"hybrid-server");
        let ec = BoxedEcdhPrivateKey::generate(CurveId::P256, &mut r);
        let (dk, _) = MlKem768DecapsKey::generate(&mut r);
        let good = p256_mlkem768_client_share(&ec, &dk);
        assert!(p256_mlkem768_server(&mut r, &good).is_ok());

        // Lengths: empty, one short, one long, the X25519MLKEM768 size,
        // and the other hybrid's size.
        for len in [0usize, 1248, 1250, 1216, 1665] {
            let mut s = good.clone();
            s.resize(len, 0);
            assert_illegal(p256_mlkem768_server(&mut r, &s));
        }
        assert_illegal(p256_mlkem768_server(&mut r, &alloc::vec![0u8; 1249]));

        // The X25519MLKEM768 order (ML-KEM first) at this group's length.
        let mut swapped = good[65..].to_vec();
        swapped.extend_from_slice(&good[..65]);
        assert_illegal(p256_mlkem768_server(&mut r, &swapped));

        // Off-curve point, valid encapsulation key.
        let mut bad_point = good.clone();
        bad_point[64] ^= 1;
        assert_illegal(p256_mlkem768_server(&mut r, &bad_point));

        // Valid point, encapsulation key with a coefficient ≥ q (FIPS 203
        // §7.2): the first 12-bit coefficient set to 0xfff.
        let mut bad_ek = good.clone();
        bad_ek[65] = 0xff;
        bad_ek[66] |= 0x0f;
        assert_illegal(p256_mlkem768_server(&mut r, &bad_ek));

        let ec384 = BoxedEcdhPrivateKey::generate(CurveId::P384, &mut r);
        let (dk1024, _) = MlKem1024DecapsKey::generate(&mut r);
        let good = p384_mlkem1024_client_share(&ec384, &dk1024);
        assert!(p384_mlkem1024_server(&mut r, &good).is_ok());
        for len in [0usize, 1664, 1666, 1249] {
            let mut s = good.clone();
            s.resize(len, 0);
            assert_illegal(p384_mlkem1024_server(&mut r, &s));
        }
        let mut bad_point = good.clone();
        bad_point[96] ^= 1;
        assert_illegal(p384_mlkem1024_server(&mut r, &bad_point));
        let mut bad_ek = good.clone();
        bad_ek[97] = 0xff;
        bad_ek[98] |= 0x0f;
        assert_illegal(p384_mlkem1024_server(&mut r, &bad_ek));
    }

    /// Hostile hybrid shares on the client. A tampered ciphertext of the
    /// right length is *not* an error: ML-KEM rejects implicitly, so the
    /// two sides just end up with different secrets.
    #[test]
    fn hybrid_client_rejects_bad_shares() {
        let mut r = rng(b"hybrid-client");
        let ec = BoxedEcdhPrivateKey::generate(CurveId::P256, &mut r);
        let (dk, _) = MlKem768DecapsKey::generate(&mut r);
        let cshare = p256_mlkem768_client_share(&ec, &dk);
        let (good, s_secret) = p256_mlkem768_server(&mut r, &cshare).unwrap();

        for len in [0usize, 1152, 1154, 1120] {
            let mut s = good.clone();
            s.resize(len, 0);
            assert_illegal(p256_mlkem768_client(&ec, &dk, &s));
        }
        assert_illegal(p256_mlkem768_client(&ec, &dk, &alloc::vec![0u8; 1153]));
        let mut bad_point = good.clone();
        bad_point[64] ^= 1;
        assert_illegal(p256_mlkem768_client(&ec, &dk, &bad_point));

        let mut bad_ct = good.clone();
        bad_ct[100] ^= 1;
        let c_secret = p256_mlkem768_client(&ec, &dk, &bad_ct).unwrap();
        assert_eq!(&c_secret.as_slice()[..32], &s_secret.as_slice()[..32]);
        assert_ne!(&c_secret.as_slice()[32..], &s_secret.as_slice()[32..]);

        // A key on the wrong curve is a caller bug, not a panic.
        let ec384 = BoxedEcdhPrivateKey::generate(CurveId::P384, &mut r);
        assert_illegal(p256_mlkem768_client(&ec384, &dk, &good));
    }
}
