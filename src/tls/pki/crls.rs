//! A store of CRLs the chain validator consults for revocation lookups.
//!
//! `CrlStore` is the counterpart to [`super::store::RootCertStore`]: it
//! holds CRLs as parsed [`CertificateRevocationList`] objects, indexed by
//! their issuer name (raw DER, RFC 5280 §7.1 byte-exact comparison).
//!
//! Revocation checking is **opt-in advisory** by default:
//!   * If the store has no CRL covering a cert's issuer, the cert is not
//!     considered revoked (i.e. the lack of a CRL is not failure).
//!   * If a CRL covering the issuer is present and signed by the issuer
//!     key (verified at chain-validation time), the cert is rejected
//!     iff [`CertificateRevocationList::is_revoked`] returns `true`.
//!   * CRLs from the store whose signature does *not* verify against the
//!     issuer chain are silently ignored (an attacker cannot poison the
//!     store with a forged CRL to deny service).
//!
//! A stricter "every cert MUST be covered" mode is not currently
//! plumbed; the design space is left open for a future `policy.require_crl`
//! field.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::tls::Error;
use crate::x509::CertificateRevocationList;

/// A set of CRLs against which peer certificate chains may be checked.
///
/// Cloning a store is cheap: the CRLs are shared behind a reference count
/// and copied only when a shared store is added to.
#[derive(Clone, Default)]
pub struct CrlStore {
    crls: Arc<Vec<CertificateRevocationList>>,
    /// SHA-256 of each CRL's DER, in the same order as `crls`: computed
    /// once at insertion so session-ticket sealing keys can be bound to the
    /// store's contents without rehashing every CRL per handshake.
    digests: Arc<Vec<[u8; 32]>>,
    /// Index of the first peer-stapled CRL, in a store built by
    /// [`merged_with`](Self::merged_with); `None` when the relying party
    /// configured every CRL held. The validator bounds the verification work
    /// a peer can cause, not the work its own configuration asks for.
    first_stapled: Option<usize>,
}

impl CrlStore {
    /// An empty store.
    pub fn new() -> Self {
        CrlStore {
            crls: Arc::new(Vec::new()),
            digests: Arc::new(Vec::new()),
            first_stapled: None,
        }
    }

    /// Adds a CRL from its DER encoding. The CRL's signature is **not**
    /// verified at this point — verification happens during chain
    /// validation, where the issuer key is known. Only the wire-format
    /// well-formedness is checked here (single SEQUENCE, parsable issuer,
    /// internal algid consistency).
    ///
    /// Adding a CRL the store already holds (byte for byte) succeeds and
    /// changes nothing. A newer CRL from the same issuer is held alongside
    /// the older ones; those stop being consulted once their `nextUpdate`
    /// has passed.
    pub fn add_der(&mut self, der: Vec<u8>) -> Result<(), Error> {
        let crl = CertificateRevocationList::from_der(der).map_err(|_| Error::BadCertificate)?;
        crl.check_signature_algid_consistent()
            .map_err(|_| Error::BadCertificate)?;
        // Cheap sanity: issuer must parse and entries must decode.
        crl.issuer().map_err(|_| Error::BadCertificate)?;
        crl.entries().map_err(|_| Error::BadCertificate)?;
        let d: [u8; 32] = <crate::hash::Sha256 as crate::hash::Digest>::digest(crl.to_der());
        if self.digests.contains(&d) {
            return Ok(());
        }
        Arc::make_mut(&mut self.crls).push(crl);
        Arc::make_mut(&mut self.digests).push(d);
        Ok(())
    }

    /// Adds a CRL from its PEM encoding (RFC 7468 `X509 CRL` label).
    pub fn add_pem(&mut self, pem: &str) -> Result<(), Error> {
        let crl = CertificateRevocationList::from_pem(pem).map_err(|_| Error::BadCertificate)?;
        self.add_der(crl.to_der().to_vec())
    }

    /// The number of CRLs held.
    pub fn len(&self) -> usize {
        self.crls.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.crls.is_empty()
    }

    /// Clone the entire store (compatibility shim for the unified
    /// [`crate::tls::Config`] builder).
    pub fn clone_store(&self) -> Self {
        self.clone()
    }

    /// Iterates every CRL whose issuer `Name` DER matches `name_der`, each
    /// with whether the peer stapled it (see
    /// [`merged_with`](Self::merged_with)) rather than the relying party
    /// configuring it.
    pub(crate) fn crls_with_issuer<'a>(
        &'a self,
        name_der: &'a [u8],
    ) -> impl Iterator<Item = (&'a CertificateRevocationList, bool)> + 'a {
        let first_stapled = self.first_stapled.unwrap_or(self.crls.len());
        self.crls
            .iter()
            .enumerate()
            .filter(move |(_, crl)| crl.issuer_der().map(|d| d == name_der).unwrap_or(false))
            .map(move |(i, crl)| (crl, i >= first_stapled))
    }

    /// SHA-256 of every CRL's DER, in insertion order. Session-ticket
    /// sealing keys mix these in, so a CRL added to (or removed from) a
    /// listener's store invalidates tickets minted before the change — a
    /// resumed handshake re-uses the original client authentication and
    /// would otherwise never consult the new CRL. An empty store yields
    /// nothing, so tickets of CRL-less listeners are unaffected.
    pub(crate) fn digests(&self) -> impl Iterator<Item = &[u8; 32]> + '_ {
        self.digests.iter()
    }

    /// Builds a new store containing every CRL from `self` followed by every
    /// CRL from `stapled`, the latter marked as peer-supplied. Used to unite
    /// the connection-config CRLs with per-connection stapled CRLs at verify
    /// time.
    pub(crate) fn merged_with(&self, stapled: &CrlStore) -> CrlStore {
        // The common cases share rather than copy: no stapled CRLs, or no
        // configured ones.
        if stapled.crls.is_empty() {
            return self.clone();
        }
        let first_stapled = Some(self.crls.len());
        if self.crls.is_empty() {
            return CrlStore {
                first_stapled,
                ..stapled.clone()
            };
        }
        let mut crls = Vec::with_capacity(self.crls.len() + stapled.crls.len());
        crls.extend(self.crls.iter().cloned());
        crls.extend(stapled.crls.iter().cloned());
        let mut digests = Vec::with_capacity(crls.len());
        digests.extend(self.digests.iter().copied());
        digests.extend(stapled.digests.iter().copied());
        CrlStore {
            crls: Arc::new(crls),
            digests: Arc::new(digests),
            first_stapled,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rsa::BoxedRsaPrivateKey;
    use crate::x509::{CertSigner, CrlBuilder, DistinguishedName, Time};

    fn rsa_a() -> BoxedRsaPrivateKey {
        BoxedRsaPrivateKey::from_pkcs1_pem(include_str!("../../../testdata/rsa2048_test_a.pem"))
            .expect("rsa key A")
    }

    #[test]
    fn add_der_and_lookup_by_issuer() {
        let key = rsa_a();
        let dn = DistinguishedName::common_name("crl-store-test");
        let mut b = CrlBuilder::new(&dn, Time::utc(2026, 1, 1, 0, 0, 0), None);
        b.revoke(&[0x42], Time::utc(2026, 1, 2, 0, 0, 0), None);
        let crl = b.sign(&CertSigner::Rsa(&key)).unwrap();

        let mut store = CrlStore::new();
        assert!(store.is_empty());
        store.add_der(crl.to_der().to_vec()).unwrap();
        assert_eq!(store.len(), 1);

        let dn_der = dn.to_der();
        let found: Vec<_> = store.crls_with_issuer(&dn_der).collect();
        assert_eq!(found.len(), 1);
        // The CRL we get back is the one we stored (matches by signature).
        assert!(
            found[0]
                .0
                .verify_signature_with(&CertSigner::Rsa(&key).public_key())
                .is_ok()
        );

        // Lookups against a *different* DN find nothing.
        let other = DistinguishedName::common_name("nope").to_der();
        assert_eq!(store.crls_with_issuer(&other).count(), 0);
    }

    /// Re-adding an identical CRL is a no-op, and a merged store tells the
    /// relying party's own CRLs from the peer's.
    #[test]
    fn duplicates_are_dropped_and_staples_are_marked() {
        let key = rsa_a();
        let dn = DistinguishedName::common_name("crl-store-test");
        let crl = |day| {
            CrlBuilder::new(&dn, Time::utc(2026, 1, day, 0, 0, 0), None)
                .sign(&CertSigner::Rsa(&key))
                .unwrap()
                .to_der()
                .to_vec()
        };
        let mut local = CrlStore::new();
        for day in [1, 2, 1] {
            local.add_der(crl(day)).unwrap();
        }
        assert_eq!(local.len(), 2);
        assert_eq!(local.digests().count(), 2);
        let mut stapled = CrlStore::new();
        stapled.add_der(crl(3)).unwrap();

        let dn_der = dn.to_der();
        let marks = |s: &CrlStore| -> Vec<bool> {
            s.crls_with_issuer(&dn_der).map(|(_, peer)| peer).collect()
        };
        assert_eq!(marks(&local), [false, false]);
        assert_eq!(marks(&local.merged_with(&CrlStore::new())), [false, false]);
        assert_eq!(marks(&local.merged_with(&stapled)), [false, false, true]);
        assert_eq!(marks(&CrlStore::new().merged_with(&stapled)), [true]);
    }

    #[test]
    fn add_der_rejects_garbage() {
        let mut store = CrlStore::new();
        // Plain garbage.
        assert!(store.add_der(alloc::vec![0u8; 4]).is_err());
        // Valid SEQUENCE but not a CRL: a tiny SEQUENCE { }.
        let bogus = alloc::vec![0x30, 0x00];
        assert!(store.add_der(bogus).is_err());
    }
}
