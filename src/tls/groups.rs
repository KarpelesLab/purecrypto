//! Public identifiers for TLS (EC)DHE groups used as configuration knobs.
//!
//! The wire-format codepoints live in `super::codec::NamedGroup`, which is
//! intentionally `pub(crate)` — the wire codec is an internal detail. This
//! module exposes a small public enum that user code can name when setting
//! per-connection preferences (e.g.
//! [`super::ConfigBuilder::preferred_key_exchange_group`]), with a
//! one-line conversion to the internal wire identifier.
//!
//! Only the groups the engine actually implements for key exchange are
//! exposed here.
//
// Don't grow this enum by reflex — every variant has to be wired through
// `key_agreement` on both sides before being legal here.

/// A named (EC)DHE group offered for TLS 1.3 key exchange.
///
/// Used as a public configuration handle (e.g. for picking a server-side
/// preferred group that triggers HelloRetryRequest, RFC 8446 §4.1.4).
///
/// `#[non_exhaustive]`: new groups (further PQ hybrids above all) keep
/// arriving, and each one would otherwise break every downstream exhaustive
/// `match`. Match with a wildcard arm, or use [`NamedGroup::name`] /
/// [`NamedGroup::codepoint`].
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum NamedGroup {
    /// secp256r1 (NIST P-256).
    Secp256r1,
    /// secp384r1 (NIST P-384).
    Secp384r1,
    /// X25519 (RFC 7748).
    X25519,
    /// X25519MLKEM768 PQ-hybrid (RFC 10024).
    X25519MlKem768,
    /// secp521r1 (NIST P-521).
    Secp521r1,
    /// SecP256r1MLKEM768 PQ-hybrid (RFC 10024): secp256r1 ECDH with
    /// ML-KEM-768.
    SecP256r1MlKem768,
    /// SecP384r1MLKEM1024 PQ-hybrid (RFC 10024): secp384r1 ECDH with
    /// ML-KEM-1024.
    SecP384r1MlKem1024,
    /// ffdhe2048: the 2048-bit RFC 7919 finite-field group. Not offered
    /// by default; see [`NamedGroup::FFDHE`].
    Ffdhe2048,
    /// ffdhe3072: the 3072-bit RFC 7919 finite-field group.
    Ffdhe3072,
    /// ffdhe4096: the 4096-bit RFC 7919 finite-field group.
    Ffdhe4096,
    /// ffdhe6144: the 6144-bit RFC 7919 finite-field group.
    Ffdhe6144,
    /// ffdhe8192: the 8192-bit RFC 7919 finite-field group.
    Ffdhe8192,
}

impl NamedGroup {
    /// The groups offered (and, on a server, accepted) when
    /// [`key_exchange_groups`](super::ConfigBuilder::key_exchange_groups)
    /// is not set, in that order: every implemented group except the
    /// RFC 7919 finite-field ones ([`NamedGroup::FFDHE`]), which are
    /// opt-in.
    pub const ALL: [NamedGroup; 7] = [
        NamedGroup::X25519MlKem768,
        NamedGroup::X25519,
        NamedGroup::Secp256r1,
        NamedGroup::Secp384r1,
        NamedGroup::SecP256r1MlKem768,
        NamedGroup::SecP384r1MlKem1024,
        NamedGroup::Secp521r1,
    ];

    /// The RFC 7919 finite-field groups, smallest first. TLS 1.3 and
    /// DTLS 1.3 implement them in both roles (RFC 8446 §4.2.8.1), but they
    /// are never offered or accepted unless listed in
    /// [`key_exchange_groups`](super::ConfigBuilder::key_exchange_groups):
    /// each costs a full-width modular exponentiation per side (milliseconds
    /// even for ffdhe2048, where X25519 takes microseconds) and a share as
    /// wide as the prime (256 to 1024 bytes). Name them for peers that
    /// speak nothing else, or for policies that require finite-field DH.
    /// (D)TLS 1.2 has no DHE cipher suites here, so they play no part in a
    /// 1.2 handshake.
    pub const FFDHE: [NamedGroup; 5] = [
        NamedGroup::Ffdhe2048,
        NamedGroup::Ffdhe3072,
        NamedGroup::Ffdhe4096,
        NamedGroup::Ffdhe6144,
        NamedGroup::Ffdhe8192,
    ];

    /// The IANA registry name (`x25519`, `secp256r1`, `secp384r1`,
    /// `secp521r1`, `X25519MLKEM768`, `SecP256r1MLKEM768`,
    /// `SecP384r1MLKEM1024`, `ffdhe2048` … `ffdhe8192`), as
    /// `openssl -groups` and log lines spell it.
    pub fn name(self) -> &'static str {
        match self {
            NamedGroup::Secp256r1 => "secp256r1",
            NamedGroup::Secp384r1 => "secp384r1",
            NamedGroup::X25519 => "x25519",
            NamedGroup::X25519MlKem768 => "X25519MLKEM768",
            NamedGroup::Secp521r1 => "secp521r1",
            NamedGroup::SecP256r1MlKem768 => "SecP256r1MLKEM768",
            NamedGroup::SecP384r1MlKem1024 => "SecP384r1MLKEM1024",
            NamedGroup::Ffdhe2048 => "ffdhe2048",
            NamedGroup::Ffdhe3072 => "ffdhe3072",
            NamedGroup::Ffdhe4096 => "ffdhe4096",
            NamedGroup::Ffdhe6144 => "ffdhe6144",
            NamedGroup::Ffdhe8192 => "ffdhe8192",
        }
    }

    /// The group with the given IANA registry name, compared without
    /// regard to case (`X25519MLKEM768` and `x25519mlkem768` both work).
    /// `None` for a name the engines do not implement.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .chain(Self::FFDHE)
            .find(|g| g.name().eq_ignore_ascii_case(name))
    }

    /// The IANA "TLS Supported Groups" codepoint (`0x001d` for x25519,
    /// `0x11ec` for X25519MLKEM768, …).
    pub fn codepoint(self) -> u16 {
        self.to_wire().0
    }

    /// The group with the given IANA codepoint, when it is one the engines
    /// implement.
    pub fn from_codepoint(codepoint: u16) -> Option<Self> {
        Self::from_wire(super::codec::NamedGroup(codepoint))
    }

    /// The group behind an internal wire codepoint, when it is one the
    /// engines implement.
    pub(crate) fn from_wire(g: super::codec::NamedGroup) -> Option<Self> {
        match g {
            super::codec::NamedGroup::SECP256R1 => Some(NamedGroup::Secp256r1),
            super::codec::NamedGroup::SECP384R1 => Some(NamedGroup::Secp384r1),
            super::codec::NamedGroup::X25519 => Some(NamedGroup::X25519),
            super::codec::NamedGroup::X25519MLKEM768 => Some(NamedGroup::X25519MlKem768),
            super::codec::NamedGroup::SECP521R1 => Some(NamedGroup::Secp521r1),
            super::codec::NamedGroup::SECP256R1MLKEM768 => Some(NamedGroup::SecP256r1MlKem768),
            super::codec::NamedGroup::SECP384R1MLKEM1024 => Some(NamedGroup::SecP384r1MlKem1024),
            super::codec::NamedGroup::FFDHE2048 => Some(NamedGroup::Ffdhe2048),
            super::codec::NamedGroup::FFDHE3072 => Some(NamedGroup::Ffdhe3072),
            super::codec::NamedGroup::FFDHE4096 => Some(NamedGroup::Ffdhe4096),
            super::codec::NamedGroup::FFDHE6144 => Some(NamedGroup::Ffdhe6144),
            super::codec::NamedGroup::FFDHE8192 => Some(NamedGroup::Ffdhe8192),
            _ => None,
        }
    }

    /// Convert to the internal wire codepoint.
    pub(crate) fn to_wire(self) -> super::codec::NamedGroup {
        match self {
            NamedGroup::Secp256r1 => super::codec::NamedGroup::SECP256R1,
            NamedGroup::Secp384r1 => super::codec::NamedGroup::SECP384R1,
            NamedGroup::X25519 => super::codec::NamedGroup::X25519,
            NamedGroup::X25519MlKem768 => super::codec::NamedGroup::X25519MLKEM768,
            NamedGroup::Secp521r1 => super::codec::NamedGroup::SECP521R1,
            NamedGroup::SecP256r1MlKem768 => super::codec::NamedGroup::SECP256R1MLKEM768,
            NamedGroup::SecP384r1MlKem1024 => super::codec::NamedGroup::SECP384R1MLKEM1024,
            NamedGroup::Ffdhe2048 => super::codec::NamedGroup::FFDHE2048,
            NamedGroup::Ffdhe3072 => super::codec::NamedGroup::FFDHE3072,
            NamedGroup::Ffdhe4096 => super::codec::NamedGroup::FFDHE4096,
            NamedGroup::Ffdhe6144 => super::codec::NamedGroup::FFDHE6144,
            NamedGroup::Ffdhe8192 => super::codec::NamedGroup::FFDHE8192,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NamedGroup;

    /// Codepoints as registered (RFC 8446 §4.2.7, RFC 10024 §7).
    #[test]
    fn codepoints_and_names_round_trip() {
        let expected = [
            (NamedGroup::X25519MlKem768, 0x11ec, "X25519MLKEM768"),
            (NamedGroup::X25519, 0x001d, "x25519"),
            (NamedGroup::Secp256r1, 0x0017, "secp256r1"),
            (NamedGroup::Secp384r1, 0x0018, "secp384r1"),
            (NamedGroup::SecP256r1MlKem768, 0x11eb, "SecP256r1MLKEM768"),
            (NamedGroup::SecP384r1MlKem1024, 0x11ed, "SecP384r1MLKEM1024"),
            (NamedGroup::Secp521r1, 0x0019, "secp521r1"),
        ];
        assert_eq!(expected.map(|(g, _, _)| g), NamedGroup::ALL);
        for (g, cp, name) in expected {
            assert_eq!(g.codepoint(), cp);
            assert_eq!(NamedGroup::from_codepoint(cp), Some(g));
            assert_eq!(g.name(), name);
            assert_eq!(NamedGroup::from_name(name), Some(g));
            assert_eq!(NamedGroup::from_name(&name.to_ascii_lowercase()), Some(g));
        }
        assert_eq!(NamedGroup::from_codepoint(0x001e), None); // x448
        assert_eq!(NamedGroup::from_name("x448"), None);
    }

    /// RFC 7919 §8 / RFC 8446 §4.2.7: ffdhe2048..ffdhe8192 are 0x0100..
    /// 0x0104, none of them in the default offer.
    #[test]
    fn ffdhe_codepoints_and_names() {
        let expected = [
            (NamedGroup::Ffdhe2048, 0x0100, "ffdhe2048"),
            (NamedGroup::Ffdhe3072, 0x0101, "ffdhe3072"),
            (NamedGroup::Ffdhe4096, 0x0102, "ffdhe4096"),
            (NamedGroup::Ffdhe6144, 0x0103, "ffdhe6144"),
            (NamedGroup::Ffdhe8192, 0x0104, "ffdhe8192"),
        ];
        assert_eq!(expected.map(|(g, _, _)| g), NamedGroup::FFDHE);
        for (g, cp, name) in expected {
            assert!(!NamedGroup::ALL.contains(&g));
            assert_eq!(g.codepoint(), cp);
            assert_eq!(NamedGroup::from_codepoint(cp), Some(g));
            assert_eq!(g.name(), name);
            assert_eq!(NamedGroup::from_name(&name.to_ascii_uppercase()), Some(g));
        }
        // 0x0105..0x01ff are reserved for future FFDHE groups.
        assert_eq!(NamedGroup::from_codepoint(0x0105), None);
    }
}
