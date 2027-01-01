//! C ABI for X.509 CRL (RFC 5280 §5) parse / verify / lookup.

use alloc::boxed::Box;

use super::common::{PcStatus, guard, slice, zero_out};
use super::x509::PcCert;
use crate::signature_registry::SignaturePolicy;
use crate::x509::CertificateRevocationList;

/// An opaque CRL.
pub struct PcCrl(CertificateRevocationList);

/// Parses a CRL from PEM (`X509 CRL`).
///
/// # Safety
/// `pem` valid for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_crl_from_pem(pem: *const u8, len: usize) -> *mut PcCrl {
    crate::ffi::common::guard_ptr(|| {
        let Some(bytes) = (unsafe { slice(pem, len) }) else {
            return core::ptr::null_mut();
        };
        let Ok(s) = core::str::from_utf8(bytes) else {
            return core::ptr::null_mut();
        };
        match CertificateRevocationList::from_pem(s) {
            Ok(crl) => Box::into_raw(Box::new(PcCrl(crl))),
            Err(_) => core::ptr::null_mut(),
        }
    })
}

/// Parses a CRL from DER.
///
/// # Safety
/// `der` valid for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_crl_from_der(der: *const u8, len: usize) -> *mut PcCrl {
    crate::ffi::common::guard_ptr(|| {
        let Some(bytes) = (unsafe { slice(der, len) }) else {
            return core::ptr::null_mut();
        };
        match CertificateRevocationList::from_der(bytes.to_vec()) {
            Ok(crl) => Box::into_raw(Box::new(PcCrl(crl))),
            Err(_) => core::ptr::null_mut(),
        }
    })
}

/// Writes `thisUpdate` to `*unix_out` as seconds since the Unix epoch.
/// Returns [`PcStatus::BadEncoding`] when the field does not decode to a time
/// from 1970 on.
///
/// # Safety
/// All pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_crl_this_update(crl: *const PcCrl, unix_out: *mut u64) -> PcStatus {
    guard(|| {
        unsafe { zero_out(unix_out) };
        if crl.is_null() || unix_out.is_null() {
            return PcStatus::NullPointer;
        }
        let time = unsafe { &*crl }.0.this_update().ok();
        let Some(unix) = time.and_then(|t| t.to_unix_checked()) else {
            return PcStatus::BadEncoding;
        };
        unsafe { *unix_out = unix };
        PcStatus::Ok
    })
}

/// Writes `nextUpdate` to `*unix_out` as seconds since the Unix epoch and 1
/// to `*has_next`. The field is optional: without it both are 0 and the
/// status is still [`PcStatus::Ok`]. Returns [`PcStatus::BadEncoding`] when it
/// does not decode to a time from 1970 on.
///
/// # Safety
/// All pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_crl_next_update(
    crl: *const PcCrl,
    unix_out: *mut u64,
    has_next: *mut i32,
) -> PcStatus {
    guard(|| {
        unsafe {
            zero_out(unix_out);
            zero_out(has_next);
        }
        if crl.is_null() || unix_out.is_null() || has_next.is_null() {
            return PcStatus::NullPointer;
        }
        let Ok(next) = unsafe { &*crl }.0.next_update() else {
            return PcStatus::BadEncoding;
        };
        let Some(next) = next else {
            return PcStatus::Ok;
        };
        let Some(unix) = next.to_unix_checked() else {
            return PcStatus::BadEncoding;
        };
        unsafe {
            *unix_out = unix;
            *has_next = 1;
        }
        PcStatus::Ok
    })
}

/// Authenticates the CRL as the current list of the CA in `issuer`: its
/// signature verifies under the certificate's key, its issuer name is the
/// certificate's subject, the certificate's keyUsage (when present) includes
/// cRLSign, and `thisUpdate <= now_unix <= nextUpdate`, with `now_unix` in
/// seconds since the Unix epoch. Returns [`PcStatus::Verification`] when any
/// of these does not hold.
///
/// Signature algorithms and key sizes are held to
/// [`SignaturePolicy::modern`]. The caller must already trust `issuer`; its
/// own chain and validity period are not checked. A CRL without `nextUpdate`
/// never becomes stale (see [`pc_crl_next_update`]).
///
/// # Safety
/// Both pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_crl_verify_at(
    crl: *const PcCrl,
    issuer: *const PcCert,
    now_unix: u64,
) -> PcStatus {
    guard(|| {
        if crl.is_null() || issuer.is_null() {
            return PcStatus::NullPointer;
        }
        let crl = &unsafe { &*crl }.0;
        let issuer = super::x509::pc_cert_inner(unsafe { &*issuer });
        let checked = crl
            .verify_issued_by(
                issuer,
                &SignaturePolicy::modern().permit("rsa-pkcs1-sha512"),
            )
            .and_then(|()| crl.check_current_at(now_unix));
        match checked {
            Ok(()) => PcStatus::Ok,
            Err(_) => PcStatus::Verification,
        }
    })
}

/// Verifies **only** that the CRL's outer signature was produced by the
/// subject public key in `issuer`. Returns [`PcStatus::Ok`] on a valid
/// signature, [`PcStatus::Verification`] otherwise.
///
/// An outdated list, or one issued under another name, passes. Use
/// [`pc_crl_verify_at`] before acting on [`pc_crl_is_revoked`]. Signature
/// algorithms and key sizes are held to [`SignaturePolicy::modern`].
///
/// # Safety
/// Both pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_crl_verify_with(crl: *const PcCrl, issuer: *const PcCert) -> PcStatus {
    guard(|| {
        if crl.is_null() || issuer.is_null() {
            return PcStatus::NullPointer;
        }
        let cert = super::x509::pc_cert_inner(unsafe { &*issuer });
        let key = match cert.subject_public_key() {
            Ok(k) => k,
            Err(_) => return PcStatus::BadEncoding,
        };
        let policy = SignaturePolicy::modern().permit("rsa-pkcs1-sha512");
        match unsafe { &*crl }
            .0
            .verify_signature_with_policy(&key, &policy)
        {
            Ok(()) => PcStatus::Ok,
            Err(_) => PcStatus::Verification,
        }
    })
}

/// Returns `1` if the CRL revokes the supplied big-endian serial, `0` if it
/// does not, and `-1` when there is no answer: a NULL argument, an empty
/// serial, or a CRL parse error.
///
/// # Safety
/// All pointers valid for their lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_crl_is_revoked(
    crl: *const PcCrl,
    serial_be: *const u8,
    len: usize,
) -> i32 {
    crate::ffi::common::guard_i32(-1, || {
        if crl.is_null() {
            return -1;
        }
        let Some(s) = (unsafe { slice(serial_be, len) }) else {
            return -1;
        };
        // No serial is empty, and "not revoked" would be the answer to a
        // question nobody asked.
        if s.is_empty() {
            return -1;
        }
        match unsafe { &*crl }.0.is_revoked(s) {
            Ok(true) => 1,
            Ok(false) => 0,
            Err(_) => -1,
        }
    })
}

/// Frees a CRL handle. NULL is ignored.
///
/// # Safety
/// `crl` from a constructor, not freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_crl_free(crl: *mut PcCrl) {
    if !crl.is_null() {
        drop(unsafe { Box::from_raw(crl) });
    }
}
