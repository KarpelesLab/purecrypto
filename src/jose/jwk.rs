//! JSON Web Key (RFC 7517) and JWK Set parsing, validation and export.

use super::json::{self, Object, Value};
use super::{Enc, Error, KeyAlg, KeyFamily, SigAlg, base64url, known_alg};
use crate::bignum::BoxedUint;
use crate::der::Reader;
use crate::ec::{
    BoxedEcdhPrivateKey, BoxedEcdsaPrivateKey, BoxedEcdsaPublicKey, CurveId, Ed448PrivateKey,
    Ed448PublicKey, Ed25519PrivateKey, Ed25519PublicKey, X448PrivateKey, X448PublicKey,
    X25519PrivateKey, X25519PublicKey,
};
use crate::hash::{Digest, Sha256};
use crate::rsa::{BoxedRsaPrivateKey, BoxedRsaPublicKey};
use crate::zeroize::Zeroizing;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

/// Minimum RSA modulus size accepted in a JWK (RFC 7518 §3.3 / §4.2 require
/// 2048-bit keys for every RSA algorithm).
pub(crate) const MIN_RSA_BITS: usize = 2048;

/// An `EC` key's curve (RFC 7518 §6.2.1.1, RFC 8812 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EcCurve {
    /// NIST P-256 (`P-256`).
    P256,
    /// NIST P-384 (`P-384`).
    P384,
    /// NIST P-521 (`P-521`).
    P521,
    /// secp256k1 (`secp256k1`).
    Secp256k1,
}

impl EcCurve {
    /// The registered `crv` name.
    pub fn name(self) -> &'static str {
        match self {
            EcCurve::P256 => "P-256",
            EcCurve::P384 => "P-384",
            EcCurve::P521 => "P-521",
            EcCurve::Secp256k1 => "secp256k1",
        }
    }

    /// Parses a registered `crv` name. `P-256K`, the pre-RFC 8812 WebCrypto
    /// spelling of secp256k1, is accepted on input (exports use
    /// `secp256k1`).
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "P-256" => EcCurve::P256,
            "P-384" => EcCurve::P384,
            "P-521" => EcCurve::P521,
            "secp256k1" | "P-256K" => EcCurve::Secp256k1,
            _ => return None,
        })
    }

    /// The JWK curve for one of the crate's curve identifiers, if JOSE
    /// defines a name for it.
    pub fn from_curve_id(id: CurveId) -> Option<Self> {
        Some(match id {
            CurveId::P256 => EcCurve::P256,
            CurveId::P384 => EcCurve::P384,
            CurveId::P521 => EcCurve::P521,
            CurveId::Secp256k1 => EcCurve::Secp256k1,
            _ => return None,
        })
    }
}

/// An `OKP` key's curve (RFC 8037 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OkpCurve {
    /// Ed25519 (signing).
    Ed25519,
    /// Ed448 (signing).
    Ed448,
    /// X25519 (key agreement).
    X25519,
    /// X448 (key agreement).
    X448,
}

impl OkpCurve {
    /// The registered `crv` name.
    pub fn name(self) -> &'static str {
        match self {
            OkpCurve::Ed25519 => "Ed25519",
            OkpCurve::Ed448 => "Ed448",
            OkpCurve::X25519 => "X25519",
            OkpCurve::X448 => "X448",
        }
    }

    /// Parses a registered `crv` name.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "Ed25519" => OkpCurve::Ed25519,
            "Ed448" => OkpCurve::Ed448,
            "X25519" => OkpCurve::X25519,
            "X448" => OkpCurve::X448,
            _ => return None,
        })
    }

    /// Whether this is a signing curve (as opposed to key agreement).
    pub fn is_signing(self) -> bool {
        matches!(self, OkpCurve::Ed25519 | OkpCurve::Ed448)
    }

    fn public_len(self) -> usize {
        match self {
            OkpCurve::Ed25519 | OkpCurve::X25519 => 32,
            OkpCurve::Ed448 => 57,
            OkpCurve::X448 => 56,
        }
    }

    fn private_len(self) -> usize {
        self.public_len()
    }
}

/// The private components of an RSA JWK (RFC 7518 §6.3.2).
#[derive(Clone, Debug)]
pub struct RsaPrivateParts {
    d: Zeroizing<Vec<u8>>,
    /// `(p, q, dp, dq, qi)` — present all together or not at all.
    crt: Option<[Zeroizing<Vec<u8>>; 5]>,
}

impl RsaPrivateParts {
    /// The private exponent, big-endian.
    pub fn d(&self) -> &[u8] {
        &self.d
    }

    /// The first prime factor `p`, when the CRT parameters are present.
    pub fn p(&self) -> Option<&[u8]> {
        self.crt.as_ref().map(|c| c[0].as_slice())
    }

    /// The second prime factor `q`, when the CRT parameters are present.
    pub fn q(&self) -> Option<&[u8]> {
        self.crt.as_ref().map(|c| c[1].as_slice())
    }
}

/// The key material of a [`Jwk`], by key type.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum JwkKey {
    /// `kty: oct` — a symmetric key.
    Oct(Zeroizing<Vec<u8>>),
    /// `kty: RSA`.
    Rsa {
        /// Modulus, big-endian.
        n: Vec<u8>,
        /// Public exponent, big-endian.
        e: Vec<u8>,
        /// Private components, when this is a private key.
        private: Option<RsaPrivateParts>,
    },
    /// `kty: EC`.
    Ec {
        /// The curve.
        crv: EcCurve,
        /// Affine x, exactly the field width.
        x: Vec<u8>,
        /// Affine y, exactly the field width.
        y: Vec<u8>,
        /// Private scalar, when this is a private key.
        d: Option<Zeroizing<Vec<u8>>>,
    },
    /// `kty: OKP`.
    Okp {
        /// The curve.
        crv: OkpCurve,
        /// The public key encoding.
        x: Vec<u8>,
        /// The private key, when this is a private key.
        d: Option<Zeroizing<Vec<u8>>>,
    },
}

impl JwkKey {
    /// The `kty` value.
    pub fn kty(&self) -> &'static str {
        match self {
            JwkKey::Oct(_) => "oct",
            JwkKey::Rsa { .. } => "RSA",
            JwkKey::Ec { .. } => "EC",
            JwkKey::Okp { .. } => "OKP",
        }
    }

    /// Whether the key carries private or secret material (`oct` keys
    /// always do).
    pub fn is_private(&self) -> bool {
        match self {
            JwkKey::Oct(_) => true,
            JwkKey::Rsa { private, .. } => private.is_some(),
            JwkKey::Ec { d, .. } | JwkKey::Okp { d, .. } => d.is_some(),
        }
    }

    pub(crate) fn matches(&self, family: KeyFamily) -> bool {
        match (family, self) {
            (KeyFamily::Oct, JwkKey::Oct(_)) => true,
            (KeyFamily::Rsa, JwkKey::Rsa { .. }) => true,
            (KeyFamily::Ec(c), JwkKey::Ec { crv, .. }) => *crv == c,
            (KeyFamily::OkpSign, JwkKey::Okp { crv, .. }) => crv.is_signing(),
            (KeyFamily::Ecdh, JwkKey::Ec { .. }) => true,
            (KeyFamily::Ecdh, JwkKey::Okp { crv, .. }) => !crv.is_signing(),
            _ => false,
        }
    }
}

/// A JSON Web Key: key material plus the `kid`, `alg`, `use` and `key_ops`
/// metadata that governs how the key may be used.
///
/// Parsing validates the key (see the [module docs](super)); the metadata
/// is enforced whenever the key is used for a JWS or JWE.
#[derive(Clone, Debug)]
pub struct Jwk {
    key: JwkKey,
    kid: Option<String>,
    alg: Option<String>,
    key_use: Option<String>,
    key_ops: Option<Vec<String>>,
    /// Whether the key meets the policy [`parse`](Self::parse) enforces.
    /// Only the infallible `from_rsa_*` constructors can make this `false`;
    /// `check_usable` then refuses every use of the key. It is stored
    /// because the ROCA check is too much work to repeat per signature.
    acceptable: bool,
}

fn b64_member(obj: &Object, name: &str) -> Result<Option<Vec<u8>>, Error> {
    match obj.get_str(name)? {
        None => Ok(None),
        Some(s) => base64url::decode(s)
            .map(Some)
            .map_err(|_| Error::InvalidKey),
    }
}

fn require_b64(obj: &Object, name: &str) -> Result<Vec<u8>, Error> {
    b64_member(obj, name)?.ok_or(Error::Malformed)
}

/// The decoded length of the base64url string `s` (exact for well-formed
/// input, padded or not), computed without decoding it.
fn base64url_decoded_len(s: &str) -> usize {
    s.trim_end_matches('=').len() * 3 / 4
}

/// Whether `bytes` is a minimal `Base64urlUInt` octet sequence (RFC 7518
/// §2, §6.3.1.1): non-empty, and no leading zero octet unless the value is
/// zero itself (a single `0x00`). One integer then has exactly one
/// encoding, which keeps RFC 7638 thumbprints (hashed over the stored
/// octets) unique per key.
fn is_minimal_uint(bytes: &[u8]) -> bool {
    match bytes {
        [] => false,
        [_] => true,
        [first, ..] => *first != 0,
    }
}

fn uint(bytes: &[u8]) -> BoxedUint {
    BoxedUint::from_be_bytes(bytes)
}

fn uint_eq(a: &BoxedUint, b: &BoxedUint) -> bool {
    !a.lt(b) && !b.lt(a)
}

/// The small primes [`roca_fingerprint`] tests residues modulo.
const ROCA_PRIMES: [u32; 38] = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167,
];

/// Whether `n` carries the ROCA (CVE-2017-15361, Infineon RSALib)
/// fingerprint: for every small prime `p` the residue `n mod p` lies in the
/// subgroup generated by 65537. A random modulus matches with probability
/// around 2⁻¹⁵⁴; a vulnerable one always does.
fn roca_fingerprint(n: &[u8]) -> bool {
    ROCA_PRIMES.iter().all(|&p| {
        let r = n.iter().fold(0u32, |acc, &b| (acc * 256 + b as u32) % p);
        let g = 65537 % p;
        let mut x = 1u32;
        loop {
            if x == r {
                return true;
            }
            x = x * g % p;
            if x == 1 {
                return false;
            }
        }
    })
}

/// Whether the RSA modulus `n` meets this module's policy: at least
/// [`MIN_RSA_BITS`] bits and no ROCA fingerprint.
fn rsa_modulus_ok(n: &[u8]) -> bool {
    uint(n).bit_len() >= MIN_RSA_BITS && !roca_fingerprint(n)
}

impl Jwk {
    /// Parses a JWK from its JSON text. The parsed JSON, which holds the
    /// base64url text of any private members, is wiped once the key is
    /// built (or refused).
    pub fn parse(text: &str) -> Result<Self, Error> {
        Self::from_object(&Zeroizing::new(json::parse_object(text)?))
    }

    /// Builds a JWK from a parsed JSON object, validating the key.
    pub fn from_object(obj: &Object) -> Result<Self, Error> {
        let kty = obj.require_str("kty")?;
        let key = match kty {
            "oct" => {
                let k = require_b64(obj, "k")?;
                if k.is_empty() {
                    return Err(Error::InvalidKey);
                }
                JwkKey::Oct(Zeroizing::new(k))
            }
            "RSA" => Self::parse_rsa(obj)?,
            "EC" => Self::parse_ec(obj)?,
            "OKP" => Self::parse_okp(obj)?,
            _ => return Err(Error::UnsupportedAlgorithm),
        };
        let kid = obj.get_str("kid")?.map(String::from);
        let alg = obj.get_str("alg")?.map(String::from);
        let key_use = obj.get_str("use")?.map(String::from);
        let key_ops = match obj.get_array("key_ops")? {
            None => None,
            Some(items) => {
                let mut ops = Vec::with_capacity(items.len());
                for item in items {
                    let op = item.as_str().ok_or(Error::Malformed)?;
                    ops.push(String::from(op));
                }
                Some(ops)
            }
        };
        let jwk = Jwk {
            key,
            kid,
            alg,
            key_use,
            key_ops,
            acceptable: true,
        };
        jwk.check_metadata()?;
        Ok(jwk)
    }

    fn parse_rsa(obj: &Object) -> Result<JwkKey, Error> {
        let n = require_b64(obj, "n")?;
        let e = require_b64(obj, "e")?;
        // Non-minimal `n` / `e` would give one key many thumbprints.
        if !is_minimal_uint(&n) || !is_minimal_uint(&e) {
            return Err(Error::InvalidKey);
        }
        if !rsa_modulus_ok(&n) {
            return Err(Error::InvalidKey);
        }
        let n_int = uint(&n);
        let e_int = uint(&e);
        BoxedRsaPublicKey::try_new(n_int.clone(), e_int.clone()).map_err(|_| Error::InvalidKey)?;
        if obj.contains("oth") {
            return Err(Error::Unsupported("oth"));
        }
        // Every private member is an integer below `n` (`d < n`, the
        // primes `p, q < n`, and `dp`, `dq`, `qi` are reduced modulo `p` or
        // `q`), so none may be longer than `n`'s minimal encoding. This is
        // checked on the encoded lengths before any decoding or arithmetic:
        // the `p·q == n` and `e·d mod (p−1)` checks below are quadratic in
        // the operand sizes, and unbounded `p` / `q` turned a few hundred
        // KiB of JSON (an attacker-supplied JWE `epk`, for one) into
        // seconds of CPU.
        let n_len = n_int.bit_len().div_ceil(8);
        for name in ["d", "p", "q", "dp", "dq", "qi"] {
            if let Some(s) = obj.get_str(name)?
                && base64url_decoded_len(s) > n_len
            {
                return Err(Error::InvalidKey);
            }
        }
        // Wrapped at once so a key refused below does not leave it behind.
        let d = b64_member(obj, "d")?.map(Zeroizing::new);
        let crt_names = ["p", "q", "dp", "dq", "qi"];
        let present = crt_names.iter().filter(|m| obj.contains(m)).count();
        let private = match d {
            None => {
                if present != 0 {
                    return Err(Error::Malformed);
                }
                None
            }
            Some(d) => {
                if !is_minimal_uint(&d) {
                    return Err(Error::InvalidKey);
                }
                let d_int = uint(&d);
                if d_int.is_zero() || !d_int.lt(&n_int) {
                    return Err(Error::InvalidKey);
                }
                let crt = match present {
                    0 => None,
                    5 => {
                        let mut parts: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(5);
                        for name in crt_names {
                            let part = Zeroizing::new(require_b64(obj, name)?);
                            if !is_minimal_uint(&part) {
                                return Err(Error::InvalidKey);
                            }
                            parts.push(part);
                        }
                        let p = uint(&parts[0]);
                        let q = uint(&parts[1]);
                        let one = BoxedUint::from_u64(1);
                        if !p.is_odd() || !q.is_odd() || !one.lt(&p) || !one.lt(&q) {
                            return Err(Error::InvalidKey);
                        }
                        if !uint_eq(&p.mul(&q), &n_int) {
                            return Err(Error::InvalidKey);
                        }
                        // e·d ≡ 1 (mod p−1) and (mod q−1), i.e. mod lcm(p−1, q−1).
                        let ed = e_int.mul(&d_int);
                        for prime in [&p, &q] {
                            let (_, r) = ed.divrem(&prime.sub(&one));
                            if !uint_eq(&r, &one) {
                                return Err(Error::InvalidKey);
                            }
                        }
                        // The CRT values are re-exported verbatim, so they
                        // must be the ones RFC 7518 §6.3.2 defines:
                        // dp = d mod (p−1), dq = d mod (q−1), qi·q ≡ 1
                        // (mod p) with qi < p. `reduce`, `mul` and the
                        // `uint_eq` borrow compare all run on a schedule
                        // fixed by the operand widths, like the checks
                        // above; only the single verdict is public.
                        let dp = uint(&parts[2]);
                        let dq = uint(&parts[3]);
                        let qi = uint(&parts[4]);
                        let dp_ok = uint_eq(&d_int.reduce(&p.sub(&one)), &dp);
                        let dq_ok = uint_eq(&d_int.reduce(&q.sub(&one)), &dq);
                        let qi_ok = qi.lt(&p) && uint_eq(&q.mul(&qi).reduce(&p), &one);
                        if !(dp_ok & dq_ok & qi_ok) {
                            return Err(Error::InvalidKey);
                        }
                        let arr: [Zeroizing<Vec<u8>>; 5] =
                            parts.try_into().expect("five CRT parts");
                        Some(arr)
                    }
                    _ => return Err(Error::Malformed),
                };
                Some(RsaPrivateParts { d, crt })
            }
        };
        Ok(JwkKey::Rsa { n, e, private })
    }

    fn parse_ec(obj: &Object) -> Result<JwkKey, Error> {
        let crv = EcCurve::from_name(obj.require_str("crv")?).ok_or(Error::UnsupportedAlgorithm)?;
        let x = require_b64(obj, "x")?;
        let y = require_b64(obj, "y")?;
        let flen = crv.field_len();
        if x.len() != flen || y.len() != flen {
            return Err(Error::InvalidKey);
        }
        let mut sec1 = Vec::with_capacity(1 + 2 * flen);
        sec1.push(0x04);
        sec1.extend_from_slice(&x);
        sec1.extend_from_slice(&y);
        BoxedEcdsaPublicKey::from_sec1(crv.curve_id(), &sec1).map_err(|_| Error::InvalidKey)?;
        let d = match b64_member(obj, "d")?.map(Zeroizing::new) {
            None => None,
            Some(d) => {
                if d.len() != crv.order_len() {
                    return Err(Error::InvalidKey);
                }
                let sk = BoxedEcdsaPrivateKey::from_bytes(crv.curve_id(), &d)
                    .map_err(|_| Error::InvalidKey)?;
                if sk.public_key().to_sec1() != sec1 {
                    return Err(Error::InvalidKey);
                }
                Some(d)
            }
        };
        Ok(JwkKey::Ec { crv, x, y, d })
    }

    fn parse_okp(obj: &Object) -> Result<JwkKey, Error> {
        let crv =
            OkpCurve::from_name(obj.require_str("crv")?).ok_or(Error::UnsupportedAlgorithm)?;
        let x = require_b64(obj, "x")?;
        if x.len() != crv.public_len() {
            return Err(Error::InvalidKey);
        }
        let d = match b64_member(obj, "d")?.map(Zeroizing::new) {
            None => None,
            Some(d) => {
                if d.len() != crv.private_len() {
                    return Err(Error::InvalidKey);
                }
                let derived: Vec<u8> = match crv {
                    OkpCurve::Ed25519 => Ed25519PrivateKey::from_bytes(array(&d))
                        .public_key()
                        .to_bytes()
                        .to_vec(),
                    OkpCurve::Ed448 => Ed448PrivateKey::from_bytes(array(&d))
                        .public_key()
                        .to_bytes()
                        .to_vec(),
                    OkpCurve::X25519 => X25519PrivateKey::from_bytes(array(&d))
                        .public_key()
                        .to_vec(),
                    OkpCurve::X448 => X448PrivateKey::from_bytes(array(&d)).public_key().to_vec(),
                };
                if derived != x {
                    return Err(Error::InvalidKey);
                }
                Some(d)
            }
        };
        Ok(JwkKey::Okp { crv, x, d })
    }

    /// Checks `alg` / `use` / `key_ops` against each other and the key.
    fn check_metadata(&self) -> Result<(), Error> {
        // RFC 7517 §4.3 requires unique operations in both parsed and built keys.
        if let Some(ops) = &self.key_ops {
            let mut seen = BTreeSet::new();
            if ops.iter().any(|op| !seen.insert(op)) {
                return Err(Error::Malformed);
            }
        }
        if let Some(alg) = self.alg.as_deref() {
            if !known_alg(alg) {
                return Err(Error::UnsupportedAlgorithm);
            }
            let (family, is_sig) = if let Some(a) = SigAlg::from_name(alg) {
                (a.family(), true)
            } else if let Some(a) = KeyAlg::from_name(alg) {
                (a.family(), false)
            } else {
                (KeyFamily::Oct, false)
            };
            if !self.key.matches(family) {
                return Err(Error::KeyMismatch);
            }
            self.check_oct_len_for_alg(alg)?;
            match self.key_use.as_deref() {
                None => {}
                Some("sig") if is_sig => {}
                Some("enc") if !is_sig => {}
                Some(_) => return Err(Error::KeyMismatch),
            }
        }
        match self.key_use.as_deref() {
            None | Some("sig") | Some("enc") => {}
            Some(_) => return Err(Error::Malformed),
        }
        if let (Some(u), Some(ops)) = (self.key_use.as_deref(), self.key_ops.as_deref()) {
            let allowed: &[&str] = if u == "sig" {
                &["sign", "verify"]
            } else {
                &[
                    "encrypt",
                    "decrypt",
                    "wrapKey",
                    "unwrapKey",
                    "deriveKey",
                    "deriveBits",
                ]
            };
            if ops.iter().any(|op| !allowed.contains(&op.as_str())) {
                return Err(Error::KeyMismatch);
            }
        }
        Ok(())
    }

    /// For an `oct` key, checks the length required by algorithm `alg`.
    pub(crate) fn check_oct_len_for_alg(&self, alg: &str) -> Result<(), Error> {
        let JwkKey::Oct(k) = &self.key else {
            return Ok(());
        };
        let ok = match alg {
            "HS256" => k.len() >= 32,
            "HS384" => k.len() >= 48,
            "HS512" => k.len() >= 64,
            "A128KW" | "A128GCMKW" => k.len() == 16,
            "A192KW" | "A192GCMKW" => k.len() == 24,
            "A256KW" | "A256GCMKW" => k.len() == 32,
            other => match Enc::from_name(other) {
                Some(enc) => k.len() == enc.key_len(),
                // dir, PBES2 passwords: any non-empty length.
                None => !k.is_empty(),
            },
        };
        if ok { Ok(()) } else { Err(Error::InvalidKey) }
    }

    /// Checks the key may be used with header algorithm `alg` for
    /// operation `op` (`sign`, `verify`, `encrypt`, `decrypt`, ...).
    /// `dir_enc` is the content-encryption name when `alg` is `dir`; the
    /// key's own `alg` may then name that content encryption or be `dir`
    /// itself (the key length is checked against the content encryption
    /// either way).
    pub(crate) fn check_usable(
        &self,
        alg: &str,
        dir_enc: Option<&str>,
        family: KeyFamily,
        is_sig: bool,
        op: &[&str],
    ) -> Result<(), Error> {
        if !self.key.matches(family) {
            return Err(Error::KeyMismatch);
        }
        if !self.acceptable {
            return Err(Error::InvalidKey);
        }
        if let Some(key_alg) = self.alg.as_deref() {
            let fits = match dir_enc {
                Some(enc) => key_alg == enc || key_alg == alg,
                None => key_alg == alg,
            };
            if !fits {
                return Err(Error::KeyMismatch);
            }
        } else if matches!(
            KeyAlg::from_name(alg),
            Some(
                KeyAlg::RSA1_5
                    | KeyAlg::Pbes2Hs256A128KW
                    | KeyAlg::Pbes2Hs384A192KW
                    | KeyAlg::Pbes2Hs512A256KW
            )
        ) {
            // RSA1_5 and the PBES2 family are only honoured for a key that
            // opts into them. PBES2 lets the message pick up to
            // `MAX_PBES2_ITERATIONS` PBKDF2 rounds, so without the opt-in
            // any `alg`-less `oct` key (an AES-KW or `dir` key, say) would
            // let a short forged token buy a large amount of CPU.
            return Err(Error::KeyMismatch);
        }
        match self.key_use.as_deref() {
            None => {}
            Some("sig") if is_sig => {}
            Some("enc") if !is_sig => {}
            Some(_) => return Err(Error::KeyMismatch),
        }
        if let Some(ops) = self.key_ops.as_deref()
            && !ops.iter().any(|o| op.contains(&o.as_str()))
        {
            return Err(Error::KeyMismatch);
        }
        self.check_oct_len_for_alg(dir_enc.unwrap_or(alg))
    }

    // ----- constructors ---------------------------------------------------

    /// A symmetric (`oct`) key.
    ///
    /// An empty `k` makes a key that no algorithm accepts (every use is
    /// [`Error::InvalidKey`]) and whose export [`parse`](Self::parse)
    /// refuses; [`try_oct`](Self::try_oct) reports it at once.
    pub fn oct(k: &[u8]) -> Self {
        Self::new(JwkKey::Oct(Zeroizing::new(k.to_vec())))
    }

    /// [`oct`](Self::oct), refusing an empty key with [`Error::InvalidKey`].
    pub fn try_oct(k: &[u8]) -> Result<Self, Error> {
        if k.is_empty() {
            return Err(Error::InvalidKey);
        }
        Ok(Self::oct(k))
    }

    fn new(key: JwkKey) -> Self {
        let acceptable = match &key {
            JwkKey::Rsa { n, .. } => rsa_modulus_ok(n),
            _ => true,
        };
        Jwk {
            acceptable,
            key,
            kid: None,
            alg: None,
            key_use: None,
            key_ops: None,
        }
    }

    fn min_be(v: &BoxedUint) -> Vec<u8> {
        v.to_be_bytes(v.bit_len().div_ceil(8).max(1))
    }

    /// An RSA public key.
    ///
    /// [`BoxedRsaPublicKey`] allows keys that the JOSE policy does not (see
    /// the [module docs](super)): a modulus under 2048 bits or with the ROCA
    /// fingerprint. Converting one works, but the result cannot be used for
    /// any JWS or JWE ([`Error::InvalidKey`]) and its export is refused by
    /// [`parse`](Self::parse).
    /// [`try_from_rsa_public`](Self::try_from_rsa_public) reports it at once.
    pub fn from_rsa_public(key: &BoxedRsaPublicKey) -> Self {
        Self::new(JwkKey::Rsa {
            n: Self::min_be(key.modulus()),
            e: Self::min_be(key.exponent()),
            private: None,
        })
    }

    /// [`from_rsa_public`](Self::from_rsa_public), refusing a key that the
    /// JOSE policy does not allow with [`Error::InvalidKey`].
    pub fn try_from_rsa_public(key: &BoxedRsaPublicKey) -> Result<Self, Error> {
        Self::from_rsa_public(key).require_acceptable()
    }

    /// An RSA private key. The CRT parameters are exported when the key
    /// carries its prime factors.
    ///
    /// A key that the JOSE policy does not allow is converted but unusable,
    /// as with [`from_rsa_public`](Self::from_rsa_public);
    /// [`try_from_rsa_private`](Self::try_from_rsa_private) reports it at
    /// once.
    pub fn from_rsa_private(key: &BoxedRsaPrivateKey) -> Self {
        let n = Self::min_be(key.modulus());
        let e = Self::min_be(key.public_key().exponent());
        let d = Zeroizing::new(Self::min_be(key.private_exponent()));
        let crt = key.primes().map(|_| {
            // `to_pkcs1_der` computes dp, dq and qInv from the primes; read
            // them back out of the RSAPrivateKey structure.
            let der = Zeroizing::new(key.to_pkcs1_der());
            let mut outer = Reader::new(&der);
            let mut seq = outer.read_sequence().expect("PKCS#1 SEQUENCE");
            let _version = seq.read_integer_bytes().expect("version");
            let mut ints: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(8);
            for _ in 0..8 {
                let v = seq.read_unsigned_integer_bytes().expect("INTEGER");
                // DER keeps a 0x00 sign byte in front of a high-bit value;
                // JWK integers are unsigned and minimal.
                let start = v.iter().position(|&b| b != 0).unwrap_or(v.len() - 1);
                ints.push(Zeroizing::new(v[start..].to_vec()));
            }
            // ints = n, e, d, p, q, dp, dq, qi
            let mut it = ints.drain(3..);
            [
                it.next().expect("p"),
                it.next().expect("q"),
                it.next().expect("dp"),
                it.next().expect("dq"),
                it.next().expect("qi"),
            ]
        });
        Self::new(JwkKey::Rsa {
            n,
            e,
            private: Some(RsaPrivateParts { d, crt }),
        })
    }

    /// [`from_rsa_private`](Self::from_rsa_private), refusing a key that the
    /// JOSE policy does not allow with [`Error::InvalidKey`].
    pub fn try_from_rsa_private(key: &BoxedRsaPrivateKey) -> Result<Self, Error> {
        Self::from_rsa_private(key).require_acceptable()
    }

    fn require_acceptable(self) -> Result<Self, Error> {
        if self.acceptable {
            Ok(self)
        } else {
            Err(Error::InvalidKey)
        }
    }

    /// An EC public key on one of the JOSE curves.
    pub fn from_ec_public(key: &BoxedEcdsaPublicKey) -> Result<Self, Error> {
        let crv = EcCurve::from_curve_id(key.curve()).ok_or(Error::UnsupportedAlgorithm)?;
        let sec1 = key.to_sec1();
        let flen = crv.field_len();
        Ok(Self::new(JwkKey::Ec {
            crv,
            x: sec1[1..1 + flen].to_vec(),
            y: sec1[1 + flen..].to_vec(),
            d: None,
        }))
    }

    /// An EC private key on one of the JOSE curves.
    pub fn from_ec_private(key: &BoxedEcdsaPrivateKey) -> Result<Self, Error> {
        let mut jwk = Self::from_ec_public(&key.public_key())?;
        // The scalar is the OCTET STRING of the SEC1 ECPrivateKey encoding.
        let der = Zeroizing::new(key.to_sec1_der());
        let mut outer = Reader::new(&der);
        let mut seq = outer.read_sequence().map_err(|_| Error::InvalidKey)?;
        seq.read_integer_bytes().map_err(|_| Error::InvalidKey)?;
        let d = seq.read_octet_string().map_err(|_| Error::InvalidKey)?;
        if let JwkKey::Ec { d: slot, .. } = &mut jwk.key {
            *slot = Some(Zeroizing::new(d.to_vec()));
        }
        Ok(jwk)
    }

    /// An Ed25519 public key.
    pub fn from_ed25519_public(key: &Ed25519PublicKey) -> Self {
        Self::new(JwkKey::Okp {
            crv: OkpCurve::Ed25519,
            x: key.to_bytes().to_vec(),
            d: None,
        })
    }

    /// An Ed25519 private key.
    pub fn from_ed25519_private(key: &Ed25519PrivateKey) -> Self {
        Self::new(JwkKey::Okp {
            crv: OkpCurve::Ed25519,
            x: key.public_key().to_bytes().to_vec(),
            d: Some(Zeroizing::new(key.to_bytes().to_vec())),
        })
    }

    /// An Ed448 public key.
    pub fn from_ed448_public(key: &Ed448PublicKey) -> Self {
        Self::new(JwkKey::Okp {
            crv: OkpCurve::Ed448,
            x: key.to_bytes().to_vec(),
            d: None,
        })
    }

    /// An Ed448 private key.
    pub fn from_ed448_private(key: &Ed448PrivateKey) -> Self {
        Self::new(JwkKey::Okp {
            crv: OkpCurve::Ed448,
            x: key.public_key().to_bytes().to_vec(),
            d: Some(Zeroizing::new(key.to_bytes().to_vec())),
        })
    }

    /// An X25519 public key.
    pub fn from_x25519_public(key: &X25519PublicKey) -> Self {
        Self::new(JwkKey::Okp {
            crv: OkpCurve::X25519,
            x: key.to_bytes().to_vec(),
            d: None,
        })
    }

    /// An X25519 private key.
    pub fn from_x25519_private(key: &X25519PrivateKey) -> Self {
        Self::new(JwkKey::Okp {
            crv: OkpCurve::X25519,
            x: key.public_key().to_vec(),
            d: Some(Zeroizing::new(key.to_bytes().to_vec())),
        })
    }

    /// An X448 public key.
    pub fn from_x448_public(key: &X448PublicKey) -> Self {
        Self::new(JwkKey::Okp {
            crv: OkpCurve::X448,
            x: key.to_bytes().to_vec(),
            d: None,
        })
    }

    /// An X448 private key.
    pub fn from_x448_private(key: &X448PrivateKey) -> Self {
        Self::new(JwkKey::Okp {
            crv: OkpCurve::X448,
            x: key.public_key().to_vec(),
            d: Some(Zeroizing::new(key.to_bytes().to_vec())),
        })
    }

    // ----- metadata -------------------------------------------------------

    /// Sets `kid`.
    pub fn with_kid(mut self, kid: &str) -> Self {
        self.kid = Some(String::from(kid));
        self
    }

    /// Sets `alg`; it must be a registered algorithm the key type can use.
    pub fn with_alg(mut self, alg: &str) -> Result<Self, Error> {
        self.alg = Some(String::from(alg));
        self.check_metadata()?;
        Ok(self)
    }

    /// Sets `use` (`sig` or `enc`).
    pub fn with_use(mut self, key_use: &str) -> Result<Self, Error> {
        self.key_use = Some(String::from(key_use));
        self.check_metadata()?;
        Ok(self)
    }

    /// Sets `key_ops`. Repeated operations return [`Error::Malformed`].
    pub fn with_key_ops(mut self, ops: &[&str]) -> Result<Self, Error> {
        self.key_ops = Some(ops.iter().map(|s| String::from(*s)).collect());
        self.check_metadata()?;
        Ok(self)
    }

    /// The key material.
    pub fn key(&self) -> &JwkKey {
        &self.key
    }

    /// The `kid`, if any.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// The `alg`, if any.
    pub fn alg(&self) -> Option<&str> {
        self.alg.as_deref()
    }

    /// The `use`, if any.
    pub fn key_use(&self) -> Option<&str> {
        self.key_use.as_deref()
    }

    /// The `key_ops`, if any.
    pub fn key_ops(&self) -> Option<&[String]> {
        self.key_ops.as_deref()
    }

    /// Whether the key carries private or secret material.
    pub fn is_private(&self) -> bool {
        self.key.is_private()
    }

    /// The public part of the key (an `oct` key has none: `None`).
    pub fn to_public(&self) -> Option<Self> {
        let key = match &self.key {
            JwkKey::Oct(_) => return None,
            JwkKey::Rsa { n, e, .. } => JwkKey::Rsa {
                n: n.clone(),
                e: e.clone(),
                private: None,
            },
            JwkKey::Ec { crv, x, y, .. } => JwkKey::Ec {
                crv: *crv,
                x: x.clone(),
                y: y.clone(),
                d: None,
            },
            JwkKey::Okp { crv, x, .. } => JwkKey::Okp {
                crv: *crv,
                x: x.clone(),
                d: None,
            },
        };
        Some(Jwk {
            key,
            kid: self.kid.clone(),
            alg: self.alg.clone(),
            key_use: self.key_use.clone(),
            key_ops: self.key_ops.clone(),
            acceptable: self.acceptable,
        })
    }

    // ----- export ---------------------------------------------------------

    /// The key as a JSON object, private members included.
    pub fn to_object(&self) -> Object {
        let mut o = Object::new();
        let b64 = |v: &[u8]| Value::String(base64url::encode(v));
        // `insert` only fails on a duplicate name, which cannot happen here.
        let _ = o.insert_str("kty", self.key.kty());
        match &self.key {
            JwkKey::Oct(k) => {
                let _ = o.insert("k", b64(k));
            }
            JwkKey::Rsa { n, e, private } => {
                let _ = o.insert("n", b64(n));
                let _ = o.insert("e", b64(e));
                if let Some(p) = private {
                    let _ = o.insert("d", b64(&p.d));
                    if let Some(crt) = &p.crt {
                        for (name, v) in ["p", "q", "dp", "dq", "qi"].iter().zip(crt.iter()) {
                            let _ = o.insert(name, b64(v));
                        }
                    }
                }
            }
            JwkKey::Ec { crv, x, y, d } => {
                let _ = o.insert_str("crv", crv.name());
                let _ = o.insert("x", b64(x));
                let _ = o.insert("y", b64(y));
                if let Some(d) = d {
                    let _ = o.insert("d", b64(d));
                }
            }
            JwkKey::Okp { crv, x, d } => {
                let _ = o.insert_str("crv", crv.name());
                let _ = o.insert("x", b64(x));
                if let Some(d) = d {
                    let _ = o.insert("d", b64(d));
                }
            }
        }
        if let Some(kid) = &self.kid {
            let _ = o.insert_str("kid", kid);
        }
        if let Some(alg) = &self.alg {
            let _ = o.insert_str("alg", alg);
        }
        if let Some(u) = &self.key_use {
            let _ = o.insert_str("use", u);
        }
        if let Some(ops) = &self.key_ops {
            let _ = o.insert(
                "key_ops",
                Value::Array(ops.iter().map(|s| Value::String(s.clone())).collect()),
            );
        }
        o
    }

    /// The key as compact JSON. For a private or symmetric key the text
    /// holds the secret; wiping it is up to the caller (for example by
    /// keeping it in a [`Zeroizing`]).
    pub fn to_json(&self) -> String {
        Zeroizing::new(self.to_object()).to_json()
    }

    /// The RFC 7638 SHA-256 thumbprint of the key.
    pub fn thumbprint_sha256(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        let mut sep = "{\"";
        // The values are base64url text and registered names, which JSON
        // writes without escapes. They are hashed piecewise: building the
        // text would leave copies of an `oct` key's secret on the heap.
        let mut member = |name: &str, value: &str| {
            for part in [sep, name, "\":\"", value, "\""] {
                hash.update(part.as_bytes());
            }
            sep = ",\"";
        };
        // Required members in lexicographic order, no whitespace.
        match &self.key {
            JwkKey::Oct(k) => {
                member("k", &Zeroizing::new(base64url::encode(k)));
                member("kty", "oct");
            }
            JwkKey::Rsa { n, e, .. } => {
                member("e", &base64url::encode(e));
                member("kty", "RSA");
                member("n", &base64url::encode(n));
            }
            JwkKey::Ec { crv, x, y, .. } => {
                member("crv", crv.name());
                member("kty", "EC");
                member("x", &base64url::encode(x));
                member("y", &base64url::encode(y));
            }
            JwkKey::Okp { crv, x, .. } => {
                member("crv", crv.name());
                member("kty", "OKP");
                member("x", &base64url::encode(x));
            }
        }
        hash.update(b"}");
        hash.finalize()
    }

    // ----- conversions to crate key types ---------------------------------

    /// The raw bytes of an `oct` key.
    pub fn oct_bytes(&self) -> Result<&[u8], Error> {
        match &self.key {
            JwkKey::Oct(k) => Ok(k),
            _ => Err(Error::KeyMismatch),
        }
    }

    /// The RSA public key.
    pub fn rsa_public_key(&self) -> Result<BoxedRsaPublicKey, Error> {
        match &self.key {
            JwkKey::Rsa { n, e, .. } => {
                BoxedRsaPublicKey::try_new(uint(n), uint(e)).map_err(|_| Error::InvalidKey)
            }
            _ => Err(Error::KeyMismatch),
        }
    }

    /// The RSA private key (with CRT / blinding when the JWK carries `p`
    /// and `q`).
    ///
    /// An RSA JWK that has `d` but none of the CRT parameters (`p`, `q`,
    /// `dp`, `dq`, `qi`) yields a key that runs the private operation as a
    /// plain `c^d mod n` **without base blinding** (see
    /// [`BoxedRsaPrivateKey::from_components`]): the exponentiation is
    /// still constant-time, but nothing randomizes its input across calls.
    /// Prefer JWKs in CRT form for decryption and signing keys.
    pub fn rsa_private_key(&self) -> Result<BoxedRsaPrivateKey, Error> {
        match &self.key {
            JwkKey::Rsa {
                n,
                e,
                private: Some(parts),
            } => {
                let (n, e, d) = (uint(n), uint(e), uint(&parts.d));
                Ok(match &parts.crt {
                    Some(crt) => BoxedRsaPrivateKey::from_components_with_primes(
                        n,
                        e,
                        d,
                        uint(&crt[0]),
                        uint(&crt[1]),
                    ),
                    None => BoxedRsaPrivateKey::from_components(n, e, d),
                })
            }
            _ => Err(Error::KeyMismatch),
        }
    }

    /// The EC public key.
    pub fn ec_public_key(&self) -> Result<BoxedEcdsaPublicKey, Error> {
        match &self.key {
            JwkKey::Ec { crv, x, y, .. } => {
                let mut sec1 = Vec::with_capacity(1 + x.len() + y.len());
                sec1.push(0x04);
                sec1.extend_from_slice(x);
                sec1.extend_from_slice(y);
                BoxedEcdsaPublicKey::from_sec1(crv.curve_id(), &sec1).map_err(|_| Error::InvalidKey)
            }
            _ => Err(Error::KeyMismatch),
        }
    }

    /// The EC curve of an `EC` key.
    pub fn ec_curve(&self) -> Option<EcCurve> {
        match &self.key {
            JwkKey::Ec { crv, .. } => Some(*crv),
            _ => None,
        }
    }

    /// The OKP curve of an `OKP` key.
    pub fn okp_curve(&self) -> Option<OkpCurve> {
        match &self.key {
            JwkKey::Okp { crv, .. } => Some(*crv),
            _ => None,
        }
    }

    /// The EC private key for signing.
    pub fn ec_private_key(&self) -> Result<BoxedEcdsaPrivateKey, Error> {
        match &self.key {
            JwkKey::Ec {
                crv, d: Some(d), ..
            } => BoxedEcdsaPrivateKey::from_bytes(crv.curve_id(), d).map_err(|_| Error::InvalidKey),
            _ => Err(Error::KeyMismatch),
        }
    }

    /// The EC private key for key agreement.
    pub fn ecdh_private_key(&self) -> Result<BoxedEcdhPrivateKey, Error> {
        match &self.key {
            JwkKey::Ec {
                crv, d: Some(d), ..
            } => BoxedEcdhPrivateKey::from_bytes(crv.curve_id(), d).map_err(|_| Error::InvalidKey),
            _ => Err(Error::KeyMismatch),
        }
    }

    fn okp_public(&self, want: OkpCurve) -> Result<&[u8], Error> {
        match &self.key {
            JwkKey::Okp { crv, x, .. } if *crv == want => Ok(x),
            _ => Err(Error::KeyMismatch),
        }
    }

    fn okp_private(&self, want: OkpCurve) -> Result<&[u8], Error> {
        match &self.key {
            JwkKey::Okp {
                crv, d: Some(d), ..
            } if *crv == want => Ok(d),
            _ => Err(Error::KeyMismatch),
        }
    }

    /// The Ed25519 public key.
    pub fn ed25519_public_key(&self) -> Result<Ed25519PublicKey, Error> {
        Ok(Ed25519PublicKey::from_bytes(array(
            self.okp_public(OkpCurve::Ed25519)?,
        )))
    }

    /// The Ed25519 private key.
    pub fn ed25519_private_key(&self) -> Result<Ed25519PrivateKey, Error> {
        Ok(Ed25519PrivateKey::from_bytes(array(
            self.okp_private(OkpCurve::Ed25519)?,
        )))
    }

    /// The Ed448 public key.
    pub fn ed448_public_key(&self) -> Result<Ed448PublicKey, Error> {
        Ok(Ed448PublicKey::from_bytes(array(
            self.okp_public(OkpCurve::Ed448)?,
        )))
    }

    /// The Ed448 private key.
    pub fn ed448_private_key(&self) -> Result<Ed448PrivateKey, Error> {
        Ok(Ed448PrivateKey::from_bytes(array(
            self.okp_private(OkpCurve::Ed448)?,
        )))
    }

    /// The X25519 public key.
    pub fn x25519_public_key(&self) -> Result<X25519PublicKey, Error> {
        Ok(X25519PublicKey::from_bytes(array(
            self.okp_public(OkpCurve::X25519)?,
        )))
    }

    /// The X25519 private key.
    pub fn x25519_private_key(&self) -> Result<X25519PrivateKey, Error> {
        Ok(X25519PrivateKey::from_bytes(array(
            self.okp_private(OkpCurve::X25519)?,
        )))
    }

    /// The X448 public key.
    pub fn x448_public_key(&self) -> Result<X448PublicKey, Error> {
        Ok(X448PublicKey::from_bytes(array(
            self.okp_public(OkpCurve::X448)?,
        )))
    }

    /// The X448 private key.
    pub fn x448_private_key(&self) -> Result<X448PrivateKey, Error> {
        Ok(X448PrivateKey::from_bytes(array(
            self.okp_private(OkpCurve::X448)?,
        )))
    }
}

/// Copies a slice whose length was already validated into an array.
fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().expect("length validated at parse time")
}

/// A JWK Set (RFC 7517 §5): a list of keys with unique `kid`s that are
/// either all public or all private/secret.
#[derive(Clone, Debug, Default)]
pub struct JwkSet {
    keys: Vec<Jwk>,
}

impl JwkSet {
    /// An empty set.
    pub fn new() -> Self {
        JwkSet { keys: Vec::new() }
    }

    /// Parses a JWK Set from its JSON text, wiping the parsed JSON
    /// afterwards like [`Jwk::parse`].
    pub fn parse(text: &str) -> Result<Self, Error> {
        Self::from_object(&Zeroizing::new(json::parse_object(text)?))
    }

    /// Builds a set from a parsed JSON object with a `keys` array.
    pub fn from_object(obj: &Object) -> Result<Self, Error> {
        let items = obj.get_array("keys")?.ok_or(Error::Malformed)?;
        let mut set = JwkSet::new();
        // The `kid`s seen so far. `push` would compare each key with every
        // earlier one, which is quadratic in a count the text controls.
        let mut kids = BTreeSet::new();
        for item in items {
            let o = item.as_object().ok_or(Error::Malformed)?;
            let key = Jwk::from_object(o)?;
            if let Some(kid) = o.get_str("kid")?
                && !kids.insert(kid)
            {
                return Err(Error::DuplicateKid);
            }
            set.push_unique(key)?;
        }
        Ok(set)
    }

    /// Adds a key, rejecting a duplicate `kid` and a public/private mix.
    /// Each call compares the `kid` with those of the keys already present.
    pub fn push(&mut self, key: Jwk) -> Result<(), Error> {
        if let Some(kid) = key.kid()
            && self.keys.iter().any(|k| k.kid() == Some(kid))
        {
            return Err(Error::DuplicateKid);
        }
        self.push_unique(key)
    }

    /// [`push`](Self::push) for a key whose `kid` is known not to be in the
    /// set.
    fn push_unique(&mut self, key: Jwk) -> Result<(), Error> {
        if let Some(first) = self.keys.first()
            && first.is_private() != key.is_private()
        {
            return Err(Error::MixedKeySet);
        }
        self.keys.push(key);
        Ok(())
    }

    /// The keys, in order.
    pub fn keys(&self) -> &[Jwk] {
        &self.keys
    }

    /// The key with `kid`, if any.
    pub fn find_by_kid(&self, kid: &str) -> Option<&Jwk> {
        self.keys.iter().find(|k| k.kid() == Some(kid))
    }

    /// Selects the key for a header: by `kid` when the header names one
    /// (that key must then pass `fits`), otherwise the unique key that
    /// passes `fits`.
    pub(crate) fn select<F>(&self, kid: Option<&str>, fits: F) -> Result<&Jwk, Error>
    where
        F: Fn(&Jwk) -> bool,
    {
        match kid {
            Some(kid) => {
                let key = self.find_by_kid(kid).ok_or(Error::NoKey)?;
                if fits(key) {
                    Ok(key)
                } else {
                    Err(Error::KeyMismatch)
                }
            }
            None => {
                let mut it = self.keys.iter().filter(|k| fits(k));
                let first = it.next().ok_or(Error::NoKey)?;
                if it.next().is_some() {
                    return Err(Error::Ambiguous);
                }
                Ok(first)
            }
        }
    }

    /// The set as a JSON object.
    pub fn to_object(&self) -> Object {
        let mut o = Object::new();
        let _ = o.insert(
            "keys",
            Value::Array(
                self.keys
                    .iter()
                    .map(|k| Value::Object(k.to_object()))
                    .collect(),
            ),
        );
        o
    }

    /// The set as compact JSON. Like [`Jwk::to_json`], the text holds the
    /// secrets of private and symmetric keys.
    pub fn to_json(&self) -> String {
        Zeroizing::new(self.to_object()).to_json()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::{Jwe, Jws};
    use crate::rng::HmacDrbg;

    /// RFC 7517 Appendix A.1.
    const RFC7517_A1: &str = r#"{"keys":
       [
         {"kty":"EC",
          "crv":"P-256",
          "x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
          "y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
          "use":"enc",
          "kid":"1"},
         {"kty":"RSA",
          "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
          "e":"AQAB",
          "alg":"RS256",
          "kid":"2011-04-29"}
       ]
     }"#;

    /// RFC 7517 Appendix A.2.
    pub(crate) const RFC7517_A2: &str = r#"{"keys":
       [
         {"kty":"EC",
          "crv":"P-256",
          "x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
          "y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
          "d":"870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE",
          "use":"enc",
          "kid":"1"},
         {"kty":"RSA",
          "n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
          "e":"AQAB",
          "d":"X4cTteJY_gn4FYPsXB8rdXix5vwsg1FLN5E3EaG6RJoVH-HLLKD9M7dx5oo7GURknchnrRweUkC7hT5fJLM0WbFAKNLWY2vv7B6NqXSzUvxT0_YSfqijwp3RTzlBaCxWp4doFk5N2o8Gy_nHNKroADIkJ46pRUohsXywbReAdYaMwFs9tv8d_cPVY3i07a3t8MN6TNwm0dSawm9v47UiCl3Sk5ZiG7xojPLu4sbg1U2jx4IBTNBznbJSzFHK66jT8bgkuqsk0GjskDJk19Z4qwjwbsnn4j2WBii3RL-Us2lGVkY8fkFzme1z0HbIkfz0Y6mqnOYtqc0X4jfcKoAC8Q",
          "p":"83i-7IvMGXoMXCskv73TKr8637FiO7Z27zv8oj6pbWUQyLPQBQxtPVnwD20R-60eTDmD2ujnMt5PoqMrm8RfmNhVWDtjjMmCMjOpSXicFHj7XOuVIYQyqVWlWEh6dN36GVZYk93N8Bc9vY41xy8B9RzzOGVQzXvNEvn7O0nVbfs",
          "q":"3dfOR9cuYq-0S-mkFLzgItgMEfFzB2q3hWehMuG0oCuqnb3vobLyumqjVZQO1dIrdwgTnCdpYzBcOfW5r370AFXjiWft_NGEiovonizhKpo9VVS78TzFgxkIdrecRezsZ-1kYd_s1qDbxtkDEgfAITAG9LUnADun4vIcb6yelxk",
          "dp":"G4sPXkc6Ya9y8oJW9_ILj4xuppu0lzi_H7VTkS8xj5SdX3coE0oimYwxIi2emTAue0UOa5dpgFGyBJ4c8tQ2VF402XRugKDTP8akYhFo5tAA77Qe_NmtuYZc3C3m3I24G2GvR5sSDxUyAN2zq8Lfn9EUms6rY3Ob8YeiKkTiBj0",
          "dq":"s9lAH9fggBsoFR8Oac2R_E2gw282rT2kGOAhvIllETE1efrA6huUUvMfBcMpn8lqeW6vzznYY5SSQF7pMdC_agI3nG8Ibp1BUb0JUiraRNqUfLhcQb_d9GF4Dh7e74WbRsobRonujTYN1xCaP6TO61jvWrX-L18txXw494Q_cgk",
          "qi":"GyM_p6JrXySiz1toFgKbWV-JdI3jQ4ypu9rbMWx3rQJBfmt0FoYzgUIZEVFEcOqwemRN81zoDAaa-Bk0KWNGDjJHZDdDmFhW3AN7lI-puxk_mHZGJ11rxyR8O55XLSe3SPmRfKwZI6yU24ZxvQKFYItdldUKGzO6Ia6zTKhAVRU",
          "alg":"RS256",
          "kid":"2011-04-29"}
       ]
     }"#;

    /// RFC 7517 Appendix A.3.
    const RFC7517_A3: &str = r#"{"keys":
       [
         {"kty":"oct",
          "alg":"A128KW",
          "k":"GawgguFyGrWKav7AX4VKUg"},
         {"kty":"oct",
          "k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow",
          "kid":"HMAC key used in JWS spec Appendix A.1 example"}
       ]
     }"#;

    #[test]
    fn rfc7517_appendix_a() {
        let pub_set = JwkSet::parse(RFC7517_A1).unwrap();
        assert_eq!(pub_set.keys().len(), 2);
        assert!(!pub_set.keys()[0].is_private());
        assert_eq!(pub_set.keys()[0].key_use(), Some("enc"));
        assert_eq!(pub_set.keys()[0].ec_curve(), Some(EcCurve::P256));
        assert_eq!(pub_set.keys()[1].alg(), Some("RS256"));
        assert_eq!(
            pub_set.find_by_kid("2011-04-29").unwrap().key().kty(),
            "RSA"
        );
        pub_set.keys()[1].rsa_public_key().unwrap();
        assert!(pub_set.keys()[1].rsa_private_key().is_err());

        let priv_set = JwkSet::parse(RFC7517_A2).unwrap();
        assert!(priv_set.keys().iter().all(Jwk::is_private));
        priv_set.keys()[0].ec_private_key().unwrap();
        let rsa = priv_set.keys()[1].rsa_private_key().unwrap();
        assert!(rsa.primes().is_some());
        // Export round-trips.
        let again = JwkSet::parse(&priv_set.to_json()).unwrap();
        assert_eq!(again.to_json(), priv_set.to_json());
        // Public projection matches the public set.
        let projected = priv_set.keys()[1].to_public().unwrap();
        assert_eq!(projected.to_json(), pub_set.keys()[1].to_json());

        let sym = JwkSet::parse(RFC7517_A3).unwrap();
        assert_eq!(sym.keys()[0].oct_bytes().unwrap().len(), 16);
        assert_eq!(sym.keys()[1].oct_bytes().unwrap().len(), 64);
        assert!(
            sym.keys()[0].clone().with_alg("HS256").is_err(),
            "16-byte HMAC key"
        );
    }

    #[test]
    fn rfc8037_examples() {
        let sk = Jwk::parse(
            r#"{"kty":"OKP","crv":"Ed25519",
   "d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
   "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
        )
        .unwrap();
        assert_eq!(
            sk.ed25519_private_key().unwrap().to_bytes()[..4],
            [0x9d, 0x61, 0xb1, 0x9d]
        );
        let pk = sk.to_public().unwrap();
        assert_eq!(
            pk.to_json(),
            r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#
        );
        assert_eq!(
            base64url::encode(&pk.thumbprint_sha256()),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
        assert_eq!(sk.thumbprint_sha256(), pk.thumbprint_sha256());
        // A.6 / A.7 key-agreement keys.
        let bob = Jwk::parse(
            r#"{"kty":"OKP","crv":"X25519","kid":"Bob","x":"3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"}"#,
        )
        .unwrap();
        assert_eq!(
            bob.x25519_public_key().unwrap().to_bytes()[..2],
            [0xde, 0x9e]
        );
        let dave = Jwk::parse(
            r#"{"kty":"OKP","crv":"X448","kid":"Dave","x":"PreoKbDNIPW8_AtZm2_sz22kYnEHvbDU80W0MCfYuXL8PjT7QjKhPKcG3LV67D2uB73BxnvzNgk"}"#,
        )
        .unwrap();
        assert_eq!(
            dave.x448_public_key().unwrap().to_bytes()[..2],
            [0x3e, 0xb7]
        );
        // Mismatched private key is rejected.
        assert_eq!(
            Jwk::parse(
                r#"{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2B","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#
            )
            .unwrap_err(),
            Error::InvalidKey
        );
    }

    /// RFC 7638 thumbprints hash exactly the JSON text of the required
    /// members, in lexicographic order, for every key type.
    #[test]
    fn thumbprint_matches_canonical_json() {
        let digest = |text: &str| Sha256::digest(text.as_bytes());
        let set = JwkSet::parse(RFC7517_A2).unwrap();
        for key in set.keys() {
            let o = key.to_object();
            let m = |name: &str| String::from(o.require_str(name).unwrap());
            let text = match key.key() {
                JwkKey::Ec { .. } => alloc::format!(
                    r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
                    m("x"),
                    m("y")
                ),
                _ => alloc::format!(r#"{{"e":"AQAB","kty":"RSA","n":"{}"}}"#, m("n")),
            };
            assert_eq!(key.thumbprint_sha256(), digest(&text));
        }
        let oct = &JwkSet::parse(RFC7517_A3).unwrap().keys()[0].clone();
        assert_eq!(
            oct.thumbprint_sha256(),
            digest(r#"{"k":"GawgguFyGrWKav7AX4VKUg","kty":"oct"}"#)
        );
        // RFC 7638 §3.1's example is the RSA key of RFC 7517 A.1.
        assert_eq!(
            base64url::encode(&set.keys()[1].thumbprint_sha256()),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }

    #[test]
    fn set_rules() {
        let mut set = JwkSet::parse(RFC7517_A1).unwrap();
        // Duplicate kid.
        let dup = set.keys()[0].clone();
        assert_eq!(set.push(dup).unwrap_err(), Error::DuplicateKid);
        // Mixing in a secret key.
        assert_eq!(
            set.push(Jwk::oct(&[1u8; 32])).unwrap_err(),
            Error::MixedKeySet
        );
        // Selection.
        assert!(set.select(Some("1"), |k| k.key().kty() == "EC").is_ok());
        assert_eq!(
            set.select(Some("1"), |k| k.key().kty() == "RSA")
                .unwrap_err(),
            Error::KeyMismatch
        );
        assert_eq!(
            set.select(Some("nope"), |_| true).unwrap_err(),
            Error::NoKey
        );
        assert_eq!(set.select(None, |_| true).unwrap_err(), Error::Ambiguous);
        assert!(set.select(None, |k| k.key().kty() == "RSA").is_ok());
    }

    /// A large set parses in order (in `n log n`, not the quadratic scan
    /// per key it used to take), and the set rules still hold throughout it.
    #[test]
    fn large_set() {
        const N: usize = 20_000;
        let text = |last: &str| {
            let mut text = String::from(r#"{"keys":["#);
            for i in 0..N {
                text.push_str(&alloc::format!(r#"{{"kty":"oct","k":"AA","kid":"k{i}"}},"#));
            }
            text.push_str(last);
            text.push_str("]}");
            text
        };
        // Any number of keys may come without a `kid`.
        let set = JwkSet::parse(&text(r#"{"kty":"oct","k":"AA"},{"kty":"oct","k":"AA"}"#)).unwrap();
        assert_eq!(set.keys().len(), N + 2);
        assert_eq!(set.keys()[N - 1].kid(), Some("k19999"));
        assert_eq!(
            JwkSet::parse(&text(r#"{"kty":"oct","k":"AA","kid":"k0"}"#)).unwrap_err(),
            Error::DuplicateKid
        );
        assert_eq!(
            JwkSet::parse(&text(
                r#"{"kty":"OKP","crv":"X25519","kid":"Bob","x":"3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"}"#
            ))
            .unwrap_err(),
            Error::MixedKeySet
        );
    }

    #[test]
    fn key_ops_builder_matches_parser() {
        let key = Jwk::oct(&[0; 32]);
        assert_eq!(
            key.clone()
                .with_key_ops(&["sign", "verify", "sign"])
                .unwrap_err(),
            Error::Malformed
        );
        let key = key.with_key_ops(&["verify", "sign"]).unwrap();
        assert_eq!(Jwk::parse(&key.to_json()).unwrap().key_ops(), key.key_ops());
    }

    #[test]
    fn rejects_bad_keys() {
        // Off-curve point (last char of y changed).
        assert!(Jwk::parse(r#"{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyN"}"#).is_err());
        // Wrong coordinate width for the curve.
        assert!(Jwk::parse(r#"{"kty":"EC","crv":"P-384","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}"#).is_err());
        // alg / curve mismatch.
        assert!(Jwk::parse(r#"{"kty":"EC","crv":"P-256","alg":"ES384","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}"#).is_err());
        // Unknown alg, bad use, sig alg with use enc.
        assert!(Jwk::parse(r#"{"kty":"oct","k":"AAAA","alg":"HS255"}"#).is_err());
        assert!(Jwk::parse(r#"{"kty":"oct","k":"AAAA","use":"mac"}"#).is_err());
        assert!(Jwk::parse(r#"{"kty":"oct","k":"AAAA","alg":"A128KW","use":"sig"}"#).is_err());
        // Empty oct key, padding in k.
        assert!(Jwk::parse(r#"{"kty":"oct","k":""}"#).is_err());
        assert!(Jwk::parse(r#"{"kty":"oct","k":"AAA="}"#).is_err());
        // Repeated or non-string key operations.
        assert_eq!(
            Jwk::parse(r#"{"kty":"oct","k":"AAAA","key_ops":["sign","verify","sign"]}"#)
                .unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            Jwk::parse(r#"{"kty":"oct","k":"AAAA","key_ops":["sign",1]}"#).unwrap_err(),
            Error::Malformed
        );
        // Unknown kty; missing members.
        assert!(Jwk::parse(r#"{"kty":"DSA"}"#).is_err());
        assert!(Jwk::parse(r#"{"kty":"RSA","n":"AQAB"}"#).is_err());
        // Small RSA key (RFC 7517 has none; build a 1024-bit-looking n).
        let n = base64url::encode(&[0xffu8; 128]);
        assert!(Jwk::parse(&alloc::format!(r#"{{"kty":"RSA","n":"{n}","e":"AQAB"}}"#)).is_err());
    }

    #[test]
    fn roca_detector() {
        // A modulus that is a product of 65537-powers residues everywhere
        // would be flagged; a random-looking one is not. Check the
        // structure with a small synthetic: n = 65537^k mod each prime is
        // hard to build, so just check a real key passes.
        let set = JwkSet::parse(RFC7517_A1).unwrap();
        if let JwkKey::Rsa { n, .. } = set.keys()[1].key() {
            assert!(!roca_fingerprint(n));
        }
        // n = 65537 itself: every residue is 65537 mod p, trivially in the subgroup.
        assert!(roca_fingerprint(&65537u32.to_be_bytes()));
    }

    #[test]
    fn crate_key_round_trips() {
        let set = JwkSet::parse(RFC7517_A2).unwrap();
        let rsa = set.keys()[1].rsa_private_key().unwrap();
        let back = Jwk::from_rsa_private(&rsa).with_kid("2011-04-29");
        let back = back.with_alg("RS256").unwrap();
        assert_eq!(back.to_json(), set.keys()[1].to_json());
        let ec = set.keys()[0].ec_private_key().unwrap();
        let back = Jwk::from_ec_private(&ec).unwrap();
        assert_eq!(
            back.to_object().get_str("d").unwrap(),
            set.keys()[0].to_object().get_str("d").unwrap()
        );
        assert_eq!(
            Jwk::from_ec_public(&ec.public_key()).unwrap().to_json(),
            set.keys()[0]
                .to_public()
                .unwrap()
                .to_json()
                .replace(",\"kid\":\"1\",\"use\":\"enc\"", "")
        );
    }

    /// Every JWS and JWE use of `weak` (a private key the policy refuses) is
    /// [`Error::InvalidKey`], and so is that of its public half.
    fn assert_unusable(weak: &Jwk, rng: &mut HmacDrbg<Sha256>) {
        let public = weak.to_public().unwrap();
        for alg in [SigAlg::RS256, SigAlg::PS256] {
            assert_eq!(
                Jws::sign_compact(weak, alg, b"x", rng).unwrap_err(),
                Error::InvalidKey
            );
            let hdr = alloc::format!(r#"{{"alg":"{}"}}"#, alg.name());
            let token = alloc::format!("{}.eA.AAAA", base64url::encode(hdr.as_bytes()));
            let jws = Jws::parse(&token).unwrap();
            for key in [weak, &public] {
                assert_eq!(jws.verify(key).unwrap_err(), Error::InvalidKey);
            }
        }
        for alg in [KeyAlg::RSA1_5, KeyAlg::RsaOaep256] {
            let weak = weak.clone().with_alg(alg.name()).unwrap();
            let public = weak.to_public().unwrap();
            assert_eq!(
                Jwe::encrypt_compact(&public, alg, Enc::A128Gcm, b"x", rng).unwrap_err(),
                Error::InvalidKey
            );
            let hdr = alloc::format!(r#"{{"alg":"{}","enc":"A128GCM"}}"#, alg.name());
            let token = alloc::format!("{}.AAAA.AA.AA.AA", base64url::encode(hdr.as_bytes()));
            assert_eq!(
                Jwe::parse(&token).unwrap().decrypt(&weak).unwrap_err(),
                Error::InvalidKey
            );
        }
        // Nor is it picked from a set.
        let mut set = JwkSet::new();
        set.push(public).unwrap();
        let token = alloc::format!("{}.eA.AAAA", base64url::encode(br#"{"alg":"RS256"}"#));
        assert_eq!(
            Jws::parse(&token)
                .unwrap()
                .verify_with_set(&set)
                .unwrap_err(),
            Error::NoKey
        );
        // `parse` refuses what `to_json` writes for it.
        assert_eq!(Jwk::parse(&weak.to_json()).unwrap_err(), Error::InvalidKey);
    }

    /// The policy `parse` enforces also holds for keys converted from the
    /// crate's key types, whose own floor is lower.
    #[test]
    fn converted_keys_meet_the_parse_policy() {
        let mut rng = HmacDrbg::<Sha256>::new(b"jose jwk tests", b"nonce", b"");
        let e = BoxedUint::from_u64(65537);
        // A 1024-bit key, which the RSA module accepts.
        let small = BoxedRsaPrivateKey::generate(1024, e.clone(), &mut rng, 12);
        assert_unusable(&Jwk::from_rsa_private(&small), &mut rng);
        assert_eq!(
            Jwk::try_from_rsa_private(&small).unwrap_err(),
            Error::InvalidKey
        );
        assert_eq!(
            Jwk::try_from_rsa_public(&small.public_key()).unwrap_err(),
            Error::InvalidKey
        );
        // A 2048-bit modulus that is 1 modulo every prime the ROCA check
        // looks at, so it carries the fingerprint.
        let mut n = Vec::from([0x80u8]);
        n.resize(256, 0);
        let primorial = ROCA_PRIMES.iter().fold(BoxedUint::from_u64(2), |m, &p| {
            m.mul(&BoxedUint::from_u64(p.into()))
        });
        let (k, _) = uint(&n).divrem(&primorial);
        let one = BoxedUint::from_u64(1);
        let n = k.add(&one).mul(&primorial).add(&one);
        assert_eq!(n.bit_len(), 2048);
        let roca = BoxedRsaPrivateKey::from_components(n, e, one);
        assert_unusable(&Jwk::from_rsa_private(&roca), &mut rng);
        assert!(Jwk::try_from_rsa_private(&roca).is_err());
        assert!(Jwk::try_from_rsa_public(&roca.public_key()).is_err());
        // An empty symmetric key serves no algorithm, the ones without a
        // fixed key length included.
        let empty = Jwk::oct(&[]);
        assert_eq!(Jwk::try_oct(&[]).unwrap_err(), Error::InvalidKey);
        for alg in ["PBES2-HS256+A128KW", "dir", "HS256", "A128KW"] {
            assert_eq!(
                empty.clone().with_alg(alg).unwrap_err(),
                Error::InvalidKey,
                "{alg}"
            );
        }
        assert_eq!(
            Jws::sign_compact(&empty, SigAlg::HS256, b"x", &mut rng).unwrap_err(),
            Error::InvalidKey
        );
        // Acceptable keys convert and stay usable.
        let set = JwkSet::parse(RFC7517_A2).unwrap();
        let rsa = set.keys()[1].rsa_private_key().unwrap();
        let key = Jwk::try_from_rsa_private(&rsa).unwrap();
        let public = Jwk::try_from_rsa_public(&rsa.public_key()).unwrap();
        let token = Jws::sign_compact(&key, SigAlg::RS256, b"x", &mut rng).unwrap();
        assert_eq!(Jws::parse(&token).unwrap().verify(&public).unwrap(), b"x");
        assert_eq!(Jwk::try_oct(&[1]).unwrap().oct_bytes().unwrap(), [1]);
    }

    /// The RFC 7517 A.2 RSA private key with members `names` replaced by
    /// one `len`-byte value.
    fn rsa_with_members(names: &[&str], len: usize) -> Object {
        let set = JwkSet::parse(RFC7517_A2).unwrap();
        let mut big = alloc::vec![0x77u8; len];
        big[0] = 0x01;
        big[len - 1] |= 1;
        let big = base64url::encode(&big);
        let mut out = Object::new();
        for (k, v) in set.keys()[1].to_object().iter() {
            let v = if names.contains(&k) {
                crate::jose::json::Value::String(big.clone())
            } else {
                v.clone()
            };
            out.insert(k, v).unwrap();
        }
        out
    }

    /// Private RSA members longer than `n` are refused before any
    /// arithmetic: a `p` and `q` of 128 KiB each used to cost seconds of
    /// schoolbook multiplication, reachable through an unauthenticated
    /// JWE `epk`.
    #[test]
    fn rsa_oversized_private_members_rejected() {
        assert!(Jwk::from_object(&rsa_with_members(&[], 1)).is_ok());
        for name in ["d", "p", "q", "dp", "dq", "qi"] {
            // One byte longer than n (256 bytes).
            let r = Jwk::from_object(&rsa_with_members(&[name], 257));
            assert!(matches!(r, Err(Error::InvalidKey)), "{name}");
        }
        let r = Jwk::from_object(&rsa_with_members(&["p", "q"], 128 * 1024));
        assert!(matches!(r, Err(Error::InvalidKey)));
    }

    /// JH-3: `dp`, `dq` and `qi` must match `d`, `p` and `q` (RFC 7518
    /// §6.3.2); an inconsistent value used to be stored and re-exported
    /// verbatim. Each is replaced by a well-formed but wrong value.
    #[test]
    fn rsa_inconsistent_crt_members_rejected() {
        let set = JwkSet::parse(RFC7517_A2).unwrap();
        let good = set.keys()[1].to_object();
        assert!(Jwk::from_object(&good).is_ok());
        let p = base64url::decode(good.get_str("p").unwrap().unwrap()).unwrap();
        for name in ["dp", "dq", "qi"] {
            let raw = base64url::decode(good.get_str(name).unwrap().unwrap()).unwrap();
            let mut wrong = raw.clone();
            let last = wrong.len() - 1;
            wrong[last] ^= 0x02;
            // qi = p is below n's width but out of range (≥ p).
            let candidates: &[&[u8]] = if name == "qi" {
                &[&wrong, &p]
            } else {
                &[&wrong]
            };
            for bad in candidates {
                let mut out = Object::new();
                for (k, v) in good.iter() {
                    let v = if k == name {
                        crate::jose::json::Value::String(base64url::encode(bad))
                    } else {
                        v.clone()
                    };
                    out.insert(k, v).unwrap();
                }
                let r = Jwk::from_object(&out);
                assert!(matches!(r, Err(Error::InvalidKey)), "{name}");
            }
        }
    }

    /// The RFC 7517 A.2 RSA private key with member `name` re-encoded with
    /// `prefix` zero octets in front of its value.
    fn rsa_with_zero_prefix(name: &str, prefix: usize) -> Object {
        let set = JwkSet::parse(RFC7517_A2).unwrap();
        let mut out = Object::new();
        for (k, v) in set.keys()[1].to_object().iter() {
            let v = if k == name {
                let raw = base64url::decode(v.as_str().unwrap()).unwrap();
                let mut padded = alloc::vec![0u8; prefix];
                padded.extend_from_slice(&raw);
                crate::jose::json::Value::String(base64url::encode(&padded))
            } else {
                v.clone()
            };
            out.insert(k, v).unwrap();
        }
        out
    }

    /// JH-1: RFC 7518 §2 / §6.3.1.1 `Base64urlUInt` values must be minimal.
    /// A leading zero octet on `n` or `e` used to be accepted and hashed
    /// verbatim by `thumbprint_sha256`, giving one key many thumbprints.
    #[test]
    fn rsa_non_minimal_integers_rejected() {
        let ok = Jwk::from_object(&rsa_with_zero_prefix("n", 0)).unwrap();
        for name in ["n", "e", "d", "p", "q", "dp", "dq", "qi"] {
            let r = Jwk::from_object(&rsa_with_zero_prefix(name, 1));
            assert!(matches!(r, Err(Error::InvalidKey)), "{name}");
        }
        // The public half too, so a padded `n` cannot mint a new thumbprint.
        let public = ok.to_public().unwrap().to_object();
        let n = base64url::decode(public.get_str("n").unwrap().unwrap()).unwrap();
        let mut padded = alloc::vec![0u8];
        padded.extend_from_slice(&n);
        let mut forged = Object::new();
        for (k, v) in public.iter() {
            let v = if k == "n" {
                crate::jose::json::Value::String(base64url::encode(&padded))
            } else {
                v.clone()
            };
            forged.insert(k, v).unwrap();
        }
        assert!(matches!(Jwk::from_object(&forged), Err(Error::InvalidKey)));
        assert!(Jwk::from_object(&public).is_ok());
        // An empty value is not a valid `Base64urlUInt` either.
        assert!(!is_minimal_uint(&[]));
        assert!(is_minimal_uint(&[0]));
        assert!(!is_minimal_uint(&[0, 1]));
    }
}
