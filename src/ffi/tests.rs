//! In-crate tests exercising the `extern "C"` entry points directly.

use alloc::vec;
use alloc::vec::Vec;

use super::common::PcStatus;
use super::{cipher, ec, hash, kdf, lms, mldsa, mlkem, quic, rsa, tls, x509, x25519, xmss};
use crate::der::pem_decode;

/// A nonce of the wrong length must be rejected *before* `pc_aead_encrypt`
/// copies the caller's plaintext into its working buffer: the per-algorithm
/// length checks used to sit after that copy, so a rejected call returned
/// `PC_UNSUPPORTED` with a full unwiped plaintext copy handed back to the
/// allocator. A rejected call must also write nothing to the output buffer.
#[test]
fn aead_encrypt_rejects_bad_nonce_lengths() {
    use cipher::{aead_id, pc_aead_encrypt};

    let key = [0x42u8; 32]; // every algorithm below takes a 32-byte key
    let pt = b"top secret plaintext";
    // (algorithm, an accepted nonce length, rejected nonce lengths)
    let cases: &[(i32, usize, &[usize])] = &[
        (aead_id::AES256_GCM, 12, &[0]),
        (aead_id::CHACHA20_POLY1305, 12, &[0, 11, 13, 24]),
        (aead_id::XCHACHA20_POLY1305, 24, &[0, 12, 23, 25]),
        (aead_id::AES256_CCM, 12, &[0, 6, 14]),
        (aead_id::AES256_CCM8, 7, &[6, 14]),
        (aead_id::AES256_GCM_SIV, 12, &[0, 11, 13]),
        (aead_id::AEGIS256, 32, &[0, 16, 31]),
    ];
    let call = |alg: i32, n: &[u8], out: &mut [u8]| -> PcStatus {
        let mut out_len = out.len();
        unsafe {
            pc_aead_encrypt(
                alg,
                key.as_ptr(),
                key.len(),
                n.as_ptr(),
                n.len(),
                core::ptr::null(),
                0,
                pt.as_ptr(),
                pt.len(),
                out.as_mut_ptr(),
                &mut out_len,
            )
        }
    };
    for &(alg, good, bads) in cases {
        let mut out = vec![0u8; pt.len() + 16];
        assert_eq!(
            call(alg, &vec![0u8; good], &mut out),
            PcStatus::Ok,
            "algorithm {alg} rejected a {good}-byte nonce it should accept"
        );
        for &bad in bads {
            let mut out = vec![0u8; pt.len() + 16];
            assert_eq!(
                call(alg, &vec![0u8; bad], &mut out),
                PcStatus::Unsupported,
                "algorithm {alg} accepted a {bad}-byte nonce"
            );
            assert!(
                out.iter().all(|b| *b == 0),
                "algorithm {alg} wrote output for a rejected {bad}-byte nonce"
            );
        }
    }
}

/// `pc_aead_decrypt` round-trips every AEAD and reports a tampered input as
/// `PC_VERIFICATION` with nothing written. Its working buffer (which holds
/// plaintext once a mode has decrypted in place) is now the self-wiping
/// `AeadBuf`, so every exit path — success, tag failure, early return, caught
/// panic — scrubs it; this pins that all those paths still behave.
#[test]
fn aead_decrypt_roundtrips_and_rejects_tampering() {
    use cipher::{aead_id, pc_aead_decrypt, pc_aead_encrypt};

    let pt = b"top secret plaintext";
    let aad = b"header";
    // (algorithm, key length, nonce length, tag length)
    let cases: &[(i32, usize, usize, usize)] = &[
        (aead_id::AES128_GCM, 16, 12, 16),
        (aead_id::AES256_GCM, 32, 12, 16),
        (aead_id::CHACHA20_POLY1305, 32, 12, 16),
        (aead_id::AES128_CCM, 16, 12, 16),
        (aead_id::AES256_CCM, 32, 12, 16),
        (aead_id::AES128_CCM8, 16, 12, 8),
        (aead_id::AES256_CCM8, 32, 12, 8),
        (aead_id::AES128_GCM_SIV, 16, 12, 16),
        (aead_id::AES256_GCM_SIV, 32, 12, 16),
        (aead_id::XCHACHA20_POLY1305, 32, 24, 16),
        (aead_id::AES128_SIV, 32, 7, 16),
        (aead_id::AES256_SIV, 64, 7, 16),
        (aead_id::AEGIS128L, 16, 16, 16),
        (aead_id::AEGIS256, 32, 32, 16),
        (aead_id::ASCON_AEAD128, 16, 16, 16),
    ];
    for &(alg, klen, nlen, tlen) in cases {
        let key = vec![0x42u8; klen];
        let nonce = vec![0x24u8; nlen];
        let mut ct = vec![0u8; pt.len() + tlen];
        let mut ct_len = ct.len();
        let st = unsafe {
            pc_aead_encrypt(
                alg,
                key.as_ptr(),
                key.len(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                pt.as_ptr(),
                pt.len(),
                ct.as_mut_ptr(),
                &mut ct_len,
            )
        };
        assert_eq!(st, PcStatus::Ok, "algorithm {alg} encrypt");
        assert_eq!(ct_len, ct.len());
        let decrypt_with =
            |nonce: &[u8], aad: &[u8], blob: &[u8], out: &mut [u8]| -> (PcStatus, usize) {
                let mut out_len = out.len();
                let st = unsafe {
                    pc_aead_decrypt(
                        alg,
                        key.as_ptr(),
                        key.len(),
                        nonce.as_ptr(),
                        nonce.len(),
                        aad.as_ptr(),
                        aad.len(),
                        blob.as_ptr(),
                        blob.len(),
                        out.as_mut_ptr(),
                        &mut out_len,
                    )
                };
                (st, out_len)
            };
        let decrypt = |blob: &[u8], out: &mut [u8]| -> (PcStatus, usize) {
            decrypt_with(&nonce, aad, blob, out)
        };
        let mut out = vec![0u8; pt.len()];
        assert_eq!(
            decrypt(&ct, &mut out),
            (PcStatus::Ok, pt.len()),
            "algorithm {alg}"
        );
        assert_eq!(&out[..], &pt[..], "algorithm {alg} round trip");
        for idx in [0, ct.len() - 1] {
            let mut bad = ct.clone();
            bad[idx] ^= 1;
            let mut out = vec![0u8; pt.len()];
            assert_eq!(
                decrypt(&bad, &mut out).0,
                PcStatus::Verification,
                "algorithm {alg} accepted a flipped byte {idx}"
            );
            assert!(
                out.iter().all(|b| *b == 0),
                "algorithm {alg} wrote on failure"
            );
        }
        // The associated data and the nonce are authenticated too. The SIV
        // ids used to drop `aad` in both directions, so every one of these
        // returned `PC_OK` and the plaintext.
        let mut bad_nonce = nonce.clone();
        bad_nonce[0] ^= 1;
        let cases: [(&str, &[u8], &[u8]); 5] = [
            ("a flipped aad byte", &nonce, b"headeR"),
            ("a truncated aad", &nonce, b"heade"),
            ("an extended aad", &nonce, b"header\0"),
            ("a dropped aad", &nonce, b""),
            ("a flipped nonce byte", &bad_nonce, aad),
        ];
        for (what, nonce, aad) in cases {
            let mut out = vec![0u8; pt.len()];
            assert_eq!(
                decrypt_with(nonce, aad, &ct, &mut out),
                (PcStatus::Verification, 0),
                "algorithm {alg} accepted {what}"
            );
            assert!(
                out.iter().all(|b| *b == 0),
                "algorithm {alg} wrote on failure"
            );
        }
    }
}

/// The AES-SIV header vector is part of the wire format: `[aad, nonce]`, and
/// `[nonce]` alone without associated data (what every release produced).
#[test]
fn aead_siv_header_vector_is_aad_then_nonce() {
    use cipher::{aead_id, pc_aead_encrypt};
    let pt = b"payload";
    let (aad, nonce) = (b"context".as_slice(), b"nonce-1".as_slice());
    for (alg, klen) in [(aead_id::AES128_SIV, 32), (aead_id::AES256_SIV, 64)] {
        let key: Vec<u8> = (0..klen).collect();
        let siv = crate::cipher::AesSiv::try_new(&key).unwrap();
        let seal = |aad: &[u8]| {
            read_out(|o, l| unsafe {
                pc_aead_encrypt(
                    alg,
                    key.as_ptr(),
                    key.len(),
                    nonce.as_ptr(),
                    nonce.len(),
                    aad.as_ptr(),
                    aad.len(),
                    pt.as_ptr(),
                    pt.len(),
                    o,
                    l,
                )
            })
        };
        assert_eq!(seal(aad), siv.try_seal(&[aad, nonce], pt).unwrap());
        assert_eq!(seal(b""), siv.try_seal(&[nonce], pt).unwrap());
    }
}

/// Caller arrays handed across the C boundary carry no alignment promise the
/// Rust side may rely on: `pc_tls_cfg_set_groups` (and the ALPN / DNS-name
/// pointer-array setters) read each element with `read_unaligned` rather than
/// an aligned deref, so a `u16` list starting at an odd address is accepted.
#[test]
fn tls_cfg_set_groups_accepts_unaligned_codepoints() {
    // x25519 (0x001D) then secp256r1 (0x0017), native-endian, at offset 1.
    let mut raw = [0u8; 1 + 2 * 2];
    raw[1..3].copy_from_slice(&0x001Du16.to_ne_bytes());
    raw[3..5].copy_from_slice(&0x0017u16.to_ne_bytes());
    let cfg = tls::pc_tls_cfg_new(0, 0x0304);
    assert!(!cfg.is_null());
    let st = unsafe { tls::pc_tls_cfg_set_groups(cfg, raw.as_ptr().add(1).cast::<u16>(), 2) };
    unsafe { tls::pc_tls_cfg_free(cfg) };
    assert_eq!(st, PcStatus::Ok);
}

/// A `pc_quic_stream_read` capacity above the 1 MiB per-call ceiling is a
/// short read returning `Ok`, not a `BufferTooSmall` whose "required" length
/// is smaller than the capacity offered.
#[test]
fn quic_stream_read_oversized_capacity_is_a_short_read() {
    let (client, server) = quic_loopback_pair();
    let payload = b"ping";
    let mut sid = u64::MAX;
    assert_eq!(
        unsafe { quic::pc_quic_open_bidi(client, &mut sid) },
        PcStatus::Ok
    );
    let mut written = 0usize;
    assert_eq!(
        unsafe {
            quic::pc_quic_stream_write(client, sid, payload.as_ptr(), payload.len(), &mut written)
        },
        PcStatus::Ok
    );
    assert_eq!(
        unsafe { quic::pc_quic_stream_finish(client, sid) },
        PcStatus::Ok
    );
    for _ in 0..8 {
        let a = unsafe { pump_quic(client, server) };
        let b = unsafe { pump_quic(server, client) };
        if a == 0 && b == 0 {
            break;
        }
    }
    let mut buf = vec![0u8; (1 << 20) + 64];
    let mut out_len = buf.len();
    let mut fin = 0i32;
    let st =
        unsafe { quic::pc_quic_stream_read(server, sid, buf.as_mut_ptr(), &mut out_len, &mut fin) };
    assert_eq!(st, PcStatus::Ok);
    assert_eq!(&buf[..out_len], &payload[..]);
    assert_eq!(fin, 1);
    unsafe {
        quic::pc_quic_free(client);
        quic::pc_quic_free(server);
    }
}

/// Malformed inputs report an input error, not `Unsupported` / `Internal`:
/// an AES-SIV blob shorter than its synthetic IV and a too-short AEAD blob
/// are `BadEncoding`, an AES-KW ciphertext that is not block-aligned is
/// `BadEncoding`, and an over-long RSA-OAEP plaintext is `BadEncoding`.
#[test]
fn malformed_inputs_report_bad_encoding() {
    use cipher::{aead_id, pc_aead_decrypt, pc_aes_kw_unwrap};

    for (alg, klen, nlen) in [
        (aead_id::AES128_SIV, 32usize, 4usize),
        (aead_id::AES256_SIV, 64, 4),
        (aead_id::AES256_GCM, 32, 12),
    ] {
        let key = vec![7u8; klen];
        let nonce = vec![9u8; nlen];
        for blob_len in [0usize, 15] {
            let blob = vec![0u8; blob_len];
            let mut out = [0u8; 32];
            let mut out_len = out.len();
            let st = unsafe {
                pc_aead_decrypt(
                    alg,
                    key.as_ptr(),
                    key.len(),
                    nonce.as_ptr(),
                    nonce.len(),
                    core::ptr::null(),
                    0,
                    blob.as_ptr(),
                    blob.len(),
                    out.as_mut_ptr(),
                    &mut out_len,
                )
            };
            assert_eq!(
                st,
                PcStatus::BadEncoding,
                "alg {alg}, {blob_len}-byte input"
            );
            assert_eq!(out_len, 0);
        }
    }

    let kek = [1u8; 16];
    for ct_len in [25usize, 31, 39] {
        let ct = vec![0u8; ct_len];
        let mut out = [0u8; 64];
        let mut out_len = out.len();
        let st = unsafe {
            pc_aes_kw_unwrap(
                kek.as_ptr(),
                kek.len(),
                ct.as_ptr(),
                ct.len(),
                out.as_mut_ptr(),
                &mut out_len,
            )
        };
        assert_eq!(st, PcStatus::BadEncoding, "{ct_len}-byte KW ciphertext");
        assert_eq!(out_len, 0);
    }
    // Block-aligned but inauthentic: still an integrity failure.
    let ct = [0u8; 24];
    let mut out = [0u8; 64];
    let mut out_len = out.len();
    let st = unsafe {
        pc_aes_kw_unwrap(
            kek.as_ptr(),
            kek.len(),
            ct.as_ptr(),
            ct.len(),
            out.as_mut_ptr(),
            &mut out_len,
        )
    };
    assert_eq!(st, PcStatus::Verification);

    let pem = crate::test_util::rsa_test_key_a().to_pkcs1_pem();
    let key = unsafe { rsa::pc_rsa_from_pem(pem.as_ptr(), pem.len()) };
    assert!(!key.is_null());
    let pub_pem = read_out(|o, l| unsafe { rsa::pc_rsa_public_to_pem(key, o, l) });
    unsafe { rsa::pc_rsa_free(key) };
    let spki = pem_decode(core::str::from_utf8(&pub_pem).unwrap(), "PUBLIC KEY").unwrap();
    let pt = vec![0x55u8; 1024];
    let mut out = vec![0u8; 1024];
    let mut out_len = out.len();
    let st = unsafe {
        rsa::pc_rsa_encrypt_oaep(
            spki.as_ptr(),
            spki.len(),
            hash::id::SHA256,
            core::ptr::null(),
            0,
            pt.as_ptr(),
            pt.len(),
            out.as_mut_ptr(),
            &mut out_len,
        )
    };
    assert_eq!(st, PcStatus::BadEncoding, "over-long OAEP plaintext");
    assert_eq!(out_len, 0);
}

/// The KDF entry points surface a parameter the KDF itself rejects — a zero
/// PBKDF2 iteration count, an HKDF output past `255 * HashLen` — as
/// `PC_UNSUPPORTED` with nothing written, rather than as a caught panic
/// (`PC_INTERNAL`). The fallible `try_*` KDFs report these directly, so no
/// pre-screen in the wrapper can drift out of step with the library.
#[test]
fn kdf_parameter_misuse_is_unsupported_not_internal() {
    let pw = b"pw";
    let salt = b"salt";
    let mut out = vec![0xAAu8; 32];
    let st = unsafe {
        kdf::pc_pbkdf2(
            hash::id::SHA256,
            pw.as_ptr(),
            pw.len(),
            salt.as_ptr(),
            salt.len(),
            0,
            out.as_mut_ptr(),
            out.len(),
        )
    };
    assert_eq!(st, PcStatus::Unsupported);
    assert!(out.iter().all(|&b| b == 0xAA), "nothing may be written");
    let st = unsafe {
        kdf::pc_pbkdf2(
            hash::id::SHA256,
            pw.as_ptr(),
            pw.len(),
            salt.as_ptr(),
            salt.len(),
            1,
            out.as_mut_ptr(),
            out.len(),
        )
    };
    assert_eq!(st, PcStatus::Ok);

    let mut big = vec![0xAAu8; 255 * 32 + 1];
    let st = unsafe {
        kdf::pc_hkdf(
            hash::id::SHA256,
            salt.as_ptr(),
            salt.len(),
            pw.as_ptr(),
            pw.len(),
            core::ptr::null(),
            0,
            big.as_mut_ptr(),
            big.len(),
        )
    };
    assert_eq!(st, PcStatus::Unsupported);
    assert!(big.iter().all(|&b| b == 0xAA), "nothing may be written");
    let st = unsafe {
        kdf::pc_hkdf(
            hash::id::SHA256,
            salt.as_ptr(),
            salt.len(),
            pw.as_ptr(),
            pw.len(),
            core::ptr::null(),
            0,
            big.as_mut_ptr(),
            255 * 32,
        )
    };
    assert_eq!(st, PcStatus::Ok);
}

/// The plain-length entry points (KDFs, XOFs) borrow their inputs and their
/// output over caller memory at once, so an `out` that overlaps an input is
/// refused with `PC_NULL_POINTER` before either borrow exists — every
/// overlap shape (identical, straddling either end, nested), against every
/// input, with nothing written; disjoint adjacent ranges still work.
#[test]
fn plain_length_outputs_must_not_overlap_inputs() {
    // One arena; inputs and output are windows into it, all reached through
    // `base` so no safe reference to the arena is ever live across a call.
    let mut arena = vec![0xAAu8; 96];
    let base = arena.as_mut_ptr();
    let untouched = || {
        unsafe { core::slice::from_raw_parts(base, 96) }
            .iter()
            .all(|&x| x == 0xAA)
    };
    let call = |ep: &dyn Fn(*const u8, usize, *const u8, usize, *mut u8, usize) -> PcStatus,
                a: (usize, usize),
                b: (usize, usize),
                out: (usize, usize)| unsafe {
        ep(
            base.add(a.0),
            a.1,
            base.add(b.0),
            b.1,
            base.add(out.0),
            out.1,
        )
    };
    type Ep = dyn Fn(*const u8, usize, *const u8, usize, *mut u8, usize) -> PcStatus;
    let hkdf: &Ep = &|a, al, b, bl, o, ol| unsafe {
        kdf::pc_hkdf(hash::id::SHA256, a, al, b, bl, core::ptr::null(), 0, o, ol)
    };
    let hkdf_info: &Ep = &|a, al, b, bl, o, ol| unsafe {
        kdf::pc_hkdf(hash::id::SHA256, core::ptr::null(), 0, a, al, b, bl, o, ol)
    };
    let pbkdf2: &Ep =
        &|a, al, b, bl, o, ol| unsafe { kdf::pc_pbkdf2(hash::id::SHA256, a, al, b, bl, 1, o, ol) };
    let scrypt: &Ep =
        &|a, al, b, bl, o, ol| unsafe { kdf::pc_scrypt(a, al, b, bl, 2, 1, 1, o, ol) };
    let argon2: &Ep = &|a, al, b, bl, o, ol| unsafe {
        kdf::pc_argon2(kdf::argon2_id::ARGON2ID, a, al, b, bl, 1, 8, 1, o, ol)
    };
    let kbkdf_counter: &Ep = &|a, al, b, bl, o, ol| unsafe {
        kdf::pc_kbkdf_counter(kdf::kbkdf_prf::HMAC_SHA256, a, al, b, bl, b, bl, o, ol)
    };
    let kbkdf_feedback: &Ep = &|a, al, b, bl, o, ol| unsafe {
        kdf::pc_kbkdf_feedback(
            kdf::kbkdf_prf::HMAC_SHA256,
            a,
            al,
            b,
            bl,
            a,
            al,
            b,
            bl,
            o,
            ol,
        )
    };
    let kbkdf_feedback_iv: &Ep = &|a, al, b, bl, o, ol| unsafe {
        kdf::pc_kbkdf_feedback(
            kdf::kbkdf_prf::HMAC_SHA256,
            a,
            al,
            a,
            al,
            b,
            bl,
            b,
            bl,
            o,
            ol,
        )
    };
    let xof: &Ep = &|a, al, _b, _bl, o, ol| unsafe { hash::pc_ascon_xof(a, al, o, ol) };
    let cxof: &Ep = &|a, al, b, bl, o, ol| unsafe { hash::pc_ascon_cxof(a, al, b, bl, o, ol) };
    // `pc_ascon_xof` has a single input, so the second range is unused there.
    let entry_points: [(&str, &Ep, bool); 10] = [
        ("pc_hkdf", hkdf, true),
        ("pc_hkdf(info)", hkdf_info, true),
        ("pc_pbkdf2", pbkdf2, true),
        ("pc_scrypt", scrypt, true),
        ("pc_argon2", argon2, true),
        ("pc_kbkdf_counter", kbkdf_counter, true),
        ("pc_kbkdf_feedback", kbkdf_feedback, true),
        ("pc_kbkdf_feedback(iv)", kbkdf_feedback_iv, true),
        ("pc_ascon_xof", xof, false),
        ("pc_ascon_cxof", cxof, true),
    ];

    // Inputs at [0, 16) and [32, 48); overlapping outputs of each shape.
    let a = (0, 16);
    let b = (32, 16);
    let overlapping = [
        ((0, 16), false), // identical to `a`
        ((8, 16), false), // straddles the end of `a`
        ((24, 16), true), // straddles the start of `b` only
        ((36, 4), true),  // nested inside `b` only
        ((40, 16), true), // straddles the end of `b` only
        ((0, 48), false), // covers both
    ];
    for (name, ep, uses_b) in &entry_points {
        for (out, only_b) in overlapping {
            let st = call(ep, a, b, out);
            if only_b && !uses_b {
                assert_eq!(st, PcStatus::Ok, "{name} out={out:?}");
                unsafe { core::slice::from_raw_parts_mut(base.add(out.0), out.1) }.fill(0xAA);
                continue;
            }
            assert_eq!(st, PcStatus::NullPointer, "{name} out={out:?}");
            assert!(untouched(), "{name}: nothing may be written");
        }
        // Adjacent but disjoint: [16, 32) and [48, 64) are fine.
        for out in [(16, 16), (48, 16)] {
            let st = call(ep, a, b, out);
            assert_eq!(st, PcStatus::Ok, "{name} out={out:?}");
            unsafe { core::slice::from_raw_parts_mut(base.add(out.0), out.1) }.fill(0xAA);
        }
        // An empty output never overlaps, wherever its pointer points (the
        // KDF may still refuse a zero-length key, but not as a pointer error).
        assert_ne!(
            call(ep, a, b, (4, 0)),
            PcStatus::NullPointer,
            "{name} empty out"
        );
    }
    drop(arena);
}

/// Sets a single ALPN protocol ("test") on a QUIC config. ALPN is
/// mandatory for QUIC (RFC 9001 §8.1) — `pc_quic_new` rejects a config
/// without it.
fn set_test_alpn(cfg: *mut quic::PcQuicCfg) {
    let alpn = b"test\0";
    let arr = [alpn.as_ptr() as *const core::ffi::c_char];
    let st = unsafe { quic::pc_quic_cfg_set_alpn(cfg, arr.as_ptr(), 1) };
    assert_eq!(st, PcStatus::Ok);
}

/// Calls an FFI writer twice (query length, then fill) and returns the bytes.
fn read_out(mut call: impl FnMut(*mut u8, *mut usize) -> PcStatus) -> Vec<u8> {
    let mut len = 0usize;
    let st = call(core::ptr::null_mut(), &mut len);
    if st == PcStatus::Ok {
        return Vec::new(); // empty output fits in a zero buffer
    }
    assert_eq!(st, PcStatus::BufferTooSmall);
    let mut buf = vec![0u8; len];
    let st = call(buf.as_mut_ptr(), &mut len);
    assert_eq!(st, PcStatus::Ok);
    buf.truncate(len);
    buf
}

#[test]
fn digest_oneshot_and_streaming() {
    let msg = b"abc";
    let expected = crate::hash::sha256(msg);

    // One-shot.
    let mut out = [0u8; 64];
    let mut len = out.len();
    let st = unsafe {
        hash::pc_digest(
            hash::id::SHA256,
            msg.as_ptr(),
            msg.len(),
            out.as_mut_ptr(),
            &mut len,
        )
    };
    assert_eq!(st, PcStatus::Ok);
    assert_eq!(&out[..len], &expected);

    // Streaming, fed in two parts.
    let h = hash::pc_hash_new(hash::id::SHA256);
    assert!(!h.is_null());
    unsafe {
        assert_eq!(hash::pc_hash_update(h, msg.as_ptr(), 1), PcStatus::Ok);
        assert_eq!(hash::pc_hash_update(h, msg[1..].as_ptr(), 2), PcStatus::Ok);
    }
    let got = read_out(|o, l| unsafe { hash::pc_hash_finish(h, o, l) });
    unsafe { hash::pc_hash_free(h) };
    assert_eq!(got, expected);

    // Unknown algorithm.
    assert!(hash::pc_hash_new(9999).is_null());
}

#[test]
fn hmac_matches() {
    let key = b"secret";
    let msg = b"message";
    let want = crate::hash::HmacSha256::mac(key, msg);
    let got = read_out(|o, l| unsafe {
        hash::pc_hmac(
            hash::id::SHA256,
            key.as_ptr(),
            key.len(),
            msg.as_ptr(),
            msg.len(),
            o,
            l,
        )
    });
    assert_eq!(got, want.as_ref());
}

/// The MAC verifiers accept exactly the tag their generator produces: not a
/// flipped bit, a truncated or extended tag, an empty one, or another message.
#[test]
fn mac_verifiers_accept_only_the_exact_tag() {
    let key = [0x0bu8; 32];
    let nonce = [7u8; 12];
    let msg = b"message";
    type Tag<'a> = alloc::boxed::Box<dyn Fn(&[u8]) -> Vec<u8> + 'a>;
    type Verify<'a> = alloc::boxed::Box<dyn Fn(&[u8], &[u8]) -> PcStatus + 'a>;
    let mut macs: Vec<(alloc::string::String, Tag, Verify)> = Vec::new();
    for alg in [hash::id::SHA256, hash::id::SHA512, hash::id::SHA3_256] {
        macs.push((
            alloc::format!("HMAC {alg}"),
            alloc::boxed::Box::new(move |m| {
                read_out(|o, l| unsafe {
                    hash::pc_hmac(alg, key.as_ptr(), 32, m.as_ptr(), m.len(), o, l)
                })
            }),
            alloc::boxed::Box::new(move |m, t| unsafe {
                hash::pc_hmac_verify(
                    alg,
                    key.as_ptr(),
                    32,
                    m.as_ptr(),
                    m.len(),
                    t.as_ptr(),
                    t.len(),
                )
            }),
        ));
    }
    for klen in [16usize, 32] {
        macs.push((
            alloc::format!("CMAC {klen}"),
            alloc::boxed::Box::new(move |m| {
                read_out(|o, l| unsafe {
                    cipher::pc_cmac(key.as_ptr(), klen, m.as_ptr(), m.len(), o, l)
                })
            }),
            alloc::boxed::Box::new(move |m, t| unsafe {
                cipher::pc_cmac_verify(key.as_ptr(), klen, m.as_ptr(), m.len(), t.as_ptr(), t.len())
            }),
        ));
        macs.push((
            alloc::format!("GMAC {klen}"),
            alloc::boxed::Box::new(move |m| {
                read_out(|o, l| unsafe {
                    cipher::pc_gmac(
                        key.as_ptr(),
                        klen,
                        nonce.as_ptr(),
                        12,
                        m.as_ptr(),
                        m.len(),
                        o,
                        l,
                    )
                })
            }),
            alloc::boxed::Box::new(move |m, t| unsafe {
                cipher::pc_gmac_verify(
                    key.as_ptr(),
                    klen,
                    nonce.as_ptr(),
                    12,
                    m.as_ptr(),
                    m.len(),
                    t.as_ptr(),
                    t.len(),
                )
            }),
        ));
    }
    for (name, tag, verify) in &macs {
        let good = tag(msg);
        assert_eq!(verify(msg, &good), PcStatus::Ok, "{name}");
        assert_eq!(verify(b"Message", &good), PcStatus::Verification, "{name}");
        let mut extended = good.clone();
        extended.push(0);
        for bad in [&good[..good.len() - 1], &good[..1], &[], &extended] {
            assert_eq!(
                verify(msg, bad),
                PcStatus::Verification,
                "{name} accepted a {}-byte tag",
                bad.len()
            );
        }
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x80;
            assert_eq!(verify(msg, &bad), PcStatus::Verification, "{name} byte {i}");
        }
    }

    // Parameters the generators refuse are refused here the same way.
    let p = key.as_ptr();
    let null = core::ptr::null();
    unsafe {
        use cipher::{pc_cmac_verify, pc_gmac_verify};
        use hash::pc_hmac_verify;
        assert_eq!(
            pc_hmac_verify(hash::id::BLAKE3, p, 32, p, 1, p, 32),
            PcStatus::Unsupported
        );
        assert_eq!(pc_cmac_verify(p, 24, p, 1, p, 16), PcStatus::Unsupported);
        assert_eq!(
            pc_gmac_verify(p, 16, p, 11, p, 1, p, 16),
            PcStatus::Unsupported
        );
        assert_eq!(
            pc_hmac_verify(hash::id::SHA256, p, 32, p, 1, null, 32),
            PcStatus::NullPointer
        );
        assert_eq!(pc_cmac_verify(p, 16, p, 1, null, 16), PcStatus::NullPointer);
        assert_eq!(
            pc_gmac_verify(p, 16, p, 12, p, 1, null, 16),
            PcStatus::NullPointer
        );
    }
}

#[test]
fn ct_eq_compares_bytes_and_lengths() {
    let eq =
        |a: &[u8], b: &[u8]| unsafe { hash::pc_ct_eq(a.as_ptr(), a.len(), b.as_ptr(), b.len()) };
    assert_eq!(eq(b"token", b"token"), PcStatus::Ok);
    assert_eq!(eq(b"", b""), PcStatus::Ok);
    for other in [b"Token".as_slice(), b"tokeN", b"toke", b"tokens", b""] {
        assert_eq!(eq(b"token", other), PcStatus::Verification);
        assert_eq!(eq(other, b"token"), PcStatus::Verification);
    }
    assert_eq!(
        unsafe { hash::pc_ct_eq(core::ptr::null(), 1, b"x".as_ptr(), 1) },
        PcStatus::NullPointer
    );
}

#[test]
fn rand_fills() {
    let mut buf = [0u8; 32];
    let st = unsafe { super::rng::pc_rand_bytes(buf.as_mut_ptr(), buf.len()) };
    assert_eq!(st, PcStatus::Ok);
    assert!(buf.iter().any(|&b| b != 0));
}

/// A requested output length a C caller can produce by accident (a negative
/// `ssize_t` widened to `size_t`) must be refused with a status code by the
/// entry points whose `out_len` is a plain length, not an in/out capacity —
/// the same screening the input-side `slice` helper already applies. Before
/// `slice_mut` these built a `from_raw_parts_mut` slice straight from the
/// caller's length and wrote through it.
#[test]
fn requested_output_lengths_are_screened() {
    let mut buf = [0u8; 32];
    let st = unsafe { super::rng::pc_rand_bytes(buf.as_mut_ptr(), usize::MAX) };
    assert_eq!(st, PcStatus::NullPointer);
    // A zero length is fine even with a NULL buffer (nothing is written).
    let st = unsafe { super::rng::pc_rand_bytes(core::ptr::null_mut(), 0) };
    assert_eq!(st, PcStatus::Ok);
    let st = unsafe {
        kdf::pc_hkdf(
            hash::id::SHA256,
            core::ptr::null(),
            0,
            buf.as_ptr(),
            buf.len(),
            core::ptr::null(),
            0,
            buf.as_mut_ptr(),
            isize::MAX as usize + 1,
        )
    };
    assert_eq!(st, PcStatus::NullPointer);
    let st = unsafe { hash::pc_ascon_xof(buf.as_ptr(), buf.len(), buf.as_mut_ptr(), usize::MAX) };
    assert_eq!(st, PcStatus::NullPointer);
    assert!(buf.iter().all(|&b| b == 0), "nothing may be written");
}

#[test]
fn ec_generate_sign_verify() {
    let key = ec::pc_ec_generate(ec::curve::P256);
    assert!(!key.is_null());

    let msg = b"ec message";
    let sig = read_out(|o, l| unsafe { ec::pc_ec_sign(key, msg.as_ptr(), msg.len(), o, l) });

    let pub_pem = read_out(|o, l| unsafe { ec::pc_ec_public_to_pem(key, o, l) });
    let spki = pem_decode(core::str::from_utf8(&pub_pem).unwrap(), "PUBLIC KEY").unwrap();

    let ok = unsafe {
        ec::pc_ec_verify(
            spki.as_ptr(),
            spki.len(),
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            sig.len(),
        )
    };
    assert_eq!(ok, PcStatus::Ok);

    // A different message must fail.
    let bad = b"ec messagX";
    let st = unsafe {
        ec::pc_ec_verify(
            spki.as_ptr(),
            spki.len(),
            bad.as_ptr(),
            bad.len(),
            sig.as_ptr(),
            sig.len(),
        )
    };
    assert_eq!(st, PcStatus::Verification);

    // Private PEM round-trips back into a usable key.
    let priv_pem = read_out(|o, l| unsafe { ec::pc_ec_private_to_pem(key, o, l) });
    let key2 = unsafe { ec::pc_ec_from_pem(priv_pem.as_ptr(), priv_pem.len()) };
    assert!(!key2.is_null());
    unsafe {
        ec::pc_ec_free(key);
        ec::pc_ec_free(key2);
    }
}

#[test]
fn rsa_sign_verify_from_pem() {
    // Load a fixed test key (no slow keygen).
    let pem = crate::test_util::rsa_test_key_a().to_pkcs1_pem();
    let key = unsafe { rsa::pc_rsa_from_pem(pem.as_ptr(), pem.len()) };
    assert!(!key.is_null());

    let msg = b"rsa message";
    let sig = read_out(|o, l| unsafe {
        rsa::pc_rsa_sign_pkcs1(key, hash::id::SHA256, msg.as_ptr(), msg.len(), o, l)
    });

    let pub_pem = read_out(|o, l| unsafe { rsa::pc_rsa_public_to_pem(key, o, l) });
    let spki = pem_decode(core::str::from_utf8(&pub_pem).unwrap(), "PUBLIC KEY").unwrap();

    let ok = unsafe {
        rsa::pc_rsa_verify_pkcs1(
            spki.as_ptr(),
            spki.len(),
            hash::id::SHA256,
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            sig.len(),
        )
    };
    assert_eq!(ok, PcStatus::Ok);
    unsafe { rsa::pc_rsa_free(key) };
}

#[test]
fn cert_parse_and_verify() {
    use crate::x509::{Certificate, DistinguishedName, Time, Validity};
    let key = crate::test_util::rsa_test_key_a();
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let pem = Certificate::self_signed(
        &key,
        &DistinguishedName::common_name("ffi cert"),
        &validity,
        1,
        true,
    )
    .unwrap()
    .to_pem();

    let cert = unsafe { x509::pc_cert_from_pem(pem.as_ptr(), pem.len()) };
    assert!(!cert.is_null());

    let spki = read_out(|o, l| unsafe { x509::pc_cert_public_key_spki(cert, o, l) });
    assert_eq!(
        spki,
        Certificate::from_pem(&pem).unwrap().spki_der().unwrap()
    );
    let encoded = read_out(|o, l| unsafe { x509::pc_cert_to_pem(cert, o, l) });
    assert_eq!(encoded, pem.as_bytes());

    // Self-signed: verifies against itself.
    assert_eq!(unsafe { x509::pc_cert_verify(cert, cert) }, PcStatus::Ok);
    unsafe { x509::pc_cert_free(cert) };
}

/// A certificate, CRL or request names its own signature algorithm, so the
/// standalone verifiers apply `SignaturePolicy::modern()`. They used to take
/// whatever the registry can verify: SHA-1, and keys under the size floors.
#[test]
fn standalone_verifiers_refuse_weak_signatures() {
    use super::{crl, csr};
    use crate::bignum::BoxedUint;
    use crate::der::{encode_bit_string, encode_sequence};
    use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
    use crate::rsa::BoxedRsaPrivateKey;
    use crate::x509::{
        CertSigner, Certificate, CertificationRequest, CrlBuilder, DistinguishedName, Time,
        Validity, algorithm_identifier, cert, oid,
    };
    let mut rng = crate::rng::HmacDrbg::<crate::hash::Sha256>::new(b"ffi-weak-sig", b"nonce", &[]);
    let name = DistinguishedName::common_name("weak.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert_status = |cert: &Certificate| {
        // The signature itself is valid: only the policy refuses it.
        cert.verify_signature_with(&cert.subject_public_key().unwrap())
            .unwrap();
        let der = cert.to_der();
        unsafe {
            let handle = x509::pc_cert_from_der(der.as_ptr(), der.len());
            assert!(!handle.is_null());
            let st = x509::pc_cert_verify(handle, handle);
            x509::pc_cert_free(handle);
            st
        }
    };

    // sha1WithRSAEncryption under a 2048-bit key.
    let rsa = BoxedRsaPrivateKey::from_pkcs1_pem(include_str!("../../testdata/rsa2048_test_a.pem"))
        .unwrap();
    let algid = algorithm_identifier(oid::SHA1_WITH_RSA, true);
    let tbs = cert::build_tbs_raw(
        1,
        &name,
        &name,
        &validity,
        &CertSigner::Rsa(&rsa).public_key().to_spki_der(),
        &algid,
        &[],
    );
    let sig = rsa.sign_pkcs1v15::<crate::hash::Sha1>(&tbs).unwrap();
    let sha1 = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());
    assert_eq!(
        cert_status(&Certificate::from_der(sha1).unwrap()),
        PcStatus::Verification,
        "SHA-1"
    );

    let rsa1024 = BoxedRsaPrivateKey::generate(1024, BoxedUint::from_u64(65537), &mut rng, 8);
    let p224 = BoxedEcdsaPrivateKey::generate(CurveId::P224, &mut rng);
    let p256 = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
    for (what, signer, want) in [
        (
            "RSA-1024",
            CertSigner::Rsa(&rsa1024),
            PcStatus::Verification,
        ),
        ("P-224", CertSigner::Ecdsa(&p224), PcStatus::Verification),
        ("RSA-2048", CertSigner::Rsa(&rsa), PcStatus::Ok),
        ("P-256", CertSigner::Ecdsa(&p256), PcStatus::Ok),
    ] {
        let ca = Certificate::self_signed_general(&signer, &name, &validity, 1, true, &[]).unwrap();
        assert_eq!(cert_status(&ca), want, "{what} certificate");

        let list = CrlBuilder::new(&name, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .sign(&signer)
            .unwrap();
        list.verify_signature_with(&signer.public_key()).unwrap();
        let request = CertificationRequest::create(&signer, &name, &[]).unwrap();
        request.verify_self_signed().unwrap();
        unsafe {
            let (ca, list, request) = (ca.to_der(), list.to_der(), request.to_der());
            let ca = x509::pc_cert_from_der(ca.as_ptr(), ca.len());
            let list = crl::pc_crl_from_der(list.as_ptr(), list.len());
            let request = csr::pc_csr_from_der(request.as_ptr(), request.len());
            assert!(!ca.is_null() && !list.is_null() && !request.is_null());
            assert_eq!(crl::pc_crl_verify_with(list, ca), want, "{what} CRL");
            assert_eq!(
                crl::pc_crl_verify_at(list, ca, 1_800_000_000),
                want,
                "{what} CRL"
            );
            assert_eq!(csr::pc_csr_verify_self_signed(request), want, "{what} CSR");
            x509::pc_cert_free(ca);
            crl::pc_crl_free(list);
            csr::pc_csr_free(request);
        }
    }
}

/// `pc_crl_verify_with` checks the signature alone, so a replayed stale CRL or
/// one from a same-key CA of another name passes it. `pc_crl_verify_at` also
/// requires a current list, the right issuer name and `cRLSign`, and the
/// accessors expose the dates.
#[test]
fn crl_verify_at_checks_time_issuer_and_key_usage() {
    use super::crl::*;
    use crate::x509::extension::{basic_constraints, key_usage};
    use crate::x509::{
        CertSigner, Certificate, CrlBuilder, DistinguishedName, KeyUsageBits, Time, Validity,
    };
    let key = crate::rsa::BoxedRsaPrivateKey::from_pkcs1_pem(include_str!(
        "../../testdata/rsa2048_test_a.pem"
    ))
    .unwrap();
    let signer = CertSigner::Rsa(&key);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let ca = |name: &str, usage: KeyUsageBits| {
        let cert = Certificate::self_signed_with_extensions(
            &signer,
            &DistinguishedName::common_name(name),
            &validity,
            1,
            &[basic_constraints(true, None), key_usage(usage)],
        )
        .unwrap();
        let handle = unsafe { x509::pc_cert_from_der(cert.to_der().as_ptr(), cert.to_der().len()) };
        assert!(!handle.is_null());
        handle
    };
    let both = KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN;
    let issuer = ca("CRL issuer", both);
    let renamed = ca("same key, another name", both);
    let no_crl_sign = ca("CRL issuer", KeyUsageBits::KEY_CERT_SIGN);

    let (this, next) = (
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2026, 2, 1, 0, 0, 0),
    );
    let list = |next: Option<Time>| {
        let mut b = CrlBuilder::new(
            &DistinguishedName::common_name("CRL issuer"),
            this.clone(),
            next,
        );
        b.revoke(&[0x1a, 0x2b], this.clone(), None);
        let crl = b.sign(&signer).unwrap();
        let handle = unsafe { pc_crl_from_der(crl.to_der().as_ptr(), crl.to_der().len()) };
        assert!(!handle.is_null());
        handle
    };
    let crl = list(Some(next.clone()));
    let open_ended = list(None);
    let (this, next) = (this.to_unix(), next.to_unix());

    let at = |crl, issuer, now| unsafe { pc_crl_verify_at(crl, issuer, now) };
    for now in [this, next] {
        assert_eq!(at(crl, issuer, now), PcStatus::Ok);
    }
    for (what, issuer, now) in [
        ("a CRL from the future", issuer, this - 1),
        ("a stale CRL", issuer, next + 1),
        ("another issuer name", renamed, this),
        ("an issuer without cRLSign", no_crl_sign, this),
    ] {
        assert_eq!(at(crl, issuer, now), PcStatus::Verification, "{what}");
        // What the signature-only entry point cannot see.
        assert_eq!(
            unsafe { pc_crl_verify_with(crl, issuer) },
            PcStatus::Ok,
            "{what}"
        );
    }
    assert_eq!(at(open_ended, issuer, u64::MAX), PcStatus::Ok);
    assert_eq!(at(core::ptr::null(), issuer, this), PcStatus::NullPointer);
    assert_eq!(at(crl, core::ptr::null(), this), PcStatus::NullPointer);

    let dates = |crl| {
        let (mut t, mut n, mut has) = (1u64, 1u64, -1i32);
        assert_eq!(unsafe { pc_crl_this_update(crl, &mut t) }, PcStatus::Ok);
        assert_eq!(
            unsafe { pc_crl_next_update(crl, &mut n, &mut has) },
            PcStatus::Ok
        );
        (t, n, has)
    };
    let revoked = |s: &[u8]| unsafe { pc_crl_is_revoked(crl, s.as_ptr(), s.len()) };
    assert_eq!(revoked(&[0x1a, 0x2b]), 1);
    assert_eq!(revoked(&[0x00, 0x1a, 0x2b]), 1);
    assert_eq!(revoked(&[0x1a, 0x2c]), 0);
    assert_eq!(revoked(&[]), -1);

    assert_eq!(dates(crl), (this, next, 1));
    assert_eq!(dates(open_ended), (this, 0, 0));
    let (mut t, mut has) = (1u64, 1i32);
    assert_eq!(
        unsafe { pc_crl_this_update(core::ptr::null(), &mut t) },
        PcStatus::NullPointer
    );
    assert_eq!(t, 0);
    t = 1;
    assert_eq!(
        unsafe { pc_crl_next_update(core::ptr::null(), &mut t, &mut has) },
        PcStatus::NullPointer
    );
    assert_eq!((t, has), (0, 0));

    unsafe {
        pc_crl_free(crl);
        pc_crl_free(open_ended);
        for cert in [issuer, renamed, no_crl_sign] {
            x509::pc_cert_free(cert);
        }
    }
}

/// I-6: `pc_mlkem_encaps`'s C ABI is "raw SPKI DER bytes" — the body must
/// accept DER (not require UTF-8 PEM framing as the original implementation
/// did).
#[test]
fn pc_mlkem_encaps_accepts_der() {
    let k = mlkem::pc_mlkem_generate(mlkem::set_id::ML_KEM_768);
    assert!(!k.is_null());

    // Export as DER. The new exporter pairs with the DER-expecting encaps.
    let der = read_out(|o, l| unsafe { mlkem::pc_mlkem_public_to_der(k, o, l) });
    assert!(!der.is_empty());

    let mut ct = vec![0u8; 1500];
    let mut ct_len = ct.len();
    let mut ss = [0u8; 32];
    let st = unsafe {
        mlkem::pc_mlkem_encaps(
            mlkem::set_id::ML_KEM_768,
            der.as_ptr(),
            der.len(),
            ct.as_mut_ptr(),
            &mut ct_len,
            ss.as_mut_ptr(),
        )
    };
    assert_eq!(st, PcStatus::Ok);
    assert_eq!(ct_len, 1088);

    unsafe { mlkem::pc_mlkem_free(k) };
}

/// `pc_quic_stream_read` clamps the caller-controlled `*out_len` to 1 MiB so
/// a hostile / pathological value (e.g. `SIZE_MAX`) cannot trigger a
/// multi-GiB allocation inside the FFI. The clamp happens before the
/// NULL-buffer check, which still rejects a NULL `out` (with `*out_len`
/// zeroed per the out-parameter contract) rather than aborting on the
/// allocation.
#[test]
fn quic_stream_read_clamps_oversized_out_len() {
    use core::ffi::c_char;
    // QuicRole::Client == 0 per the enum.
    let cfg = quic::pc_quic_cfg_new(0);
    assert!(!cfg.is_null());
    // SNI required for client-mode pc_quic_new.
    let sni = b"loopback.example\0";
    let st = unsafe { quic::pc_quic_cfg_set_server_name(cfg, sni.as_ptr() as *const c_char) };
    assert_eq!(st, PcStatus::Ok);
    // Disable certificate verification so the client builds without a
    // trust store (we never actually run the handshake — we just need
    // a valid PcQuic to call stream_read on).
    let _ = unsafe { quic::pc_quic_cfg_set_verify_certificates(cfg, 0) };
    set_test_alpn(cfg);
    let q = unsafe { quic::pc_quic_new(cfg) };
    assert!(!q.is_null(), "expected a constructible client");

    let mut out_len: usize = usize::MAX;
    let mut fin: i32 = 0;
    let st =
        unsafe { quic::pc_quic_stream_read(q, 0, core::ptr::null_mut(), &mut out_len, &mut fin) };
    assert_eq!(st, PcStatus::NullPointer);
    assert_eq!(out_len, 0);

    unsafe { quic::pc_quic_free(q) };
    unsafe { quic::pc_quic_cfg_free(cfg) };
}

/// `pc_dtls_cfg_set_cookie_secret` now takes an explicit length; any width
/// other than 32 is rejected up front instead of silently reading past the
/// end of a short caller buffer.
#[test]
fn dtls_cookie_secret_rejects_wrong_length() {
    // PC_TLS_SERVER == 1, PC_DTLS_1_2 == 0xFEFD (kept in sync with the
    // C header at `include/purecrypto.h`).
    let cfg = tls::pc_tls_cfg_new(1, 0xFEFD_u32 as i32);
    assert!(!cfg.is_null());

    // The 32-byte happy path.
    let ok_secret = [0xa5u8; 32];
    let st =
        unsafe { tls::pc_dtls_cfg_set_cookie_secret(cfg, ok_secret.as_ptr(), ok_secret.len()) };
    assert_eq!(st, PcStatus::Ok);

    // 31 bytes — too short; must be rejected without reading past the end.
    let short = [0u8; 31];
    let st = unsafe { tls::pc_dtls_cfg_set_cookie_secret(cfg, short.as_ptr(), short.len()) };
    assert_eq!(st, PcStatus::Unsupported);

    // 33 bytes — too long; same rejection.
    let long = [0u8; 33];
    let st = unsafe { tls::pc_dtls_cfg_set_cookie_secret(cfg, long.as_ptr(), long.len()) };
    assert_eq!(st, PcStatus::Unsupported);

    // NULL secret with non-zero length → NullPointer.
    let st = unsafe { tls::pc_dtls_cfg_set_cookie_secret(cfg, core::ptr::null(), 32) };
    assert_eq!(st, PcStatus::NullPointer);

    unsafe { tls::pc_tls_cfg_free(cfg) };
}

/// `pc_quic_set_peer_addr` now takes an explicit length; any width other
/// than 16 is rejected up front. Tests both the IPv4-mapped happy path and
/// the rejection paths.
#[test]
fn quic_set_peer_addr_rejects_wrong_length() {
    use core::ffi::c_char;
    let cfg = quic::pc_quic_cfg_new(0);
    assert!(!cfg.is_null());
    let sni = b"loopback.example\0";
    let st = unsafe { quic::pc_quic_cfg_set_server_name(cfg, sni.as_ptr() as *const c_char) };
    assert_eq!(st, PcStatus::Ok);
    let _ = unsafe { quic::pc_quic_cfg_set_verify_certificates(cfg, 0) };
    set_test_alpn(cfg);
    let q = unsafe { quic::pc_quic_new(cfg) };
    assert!(!q.is_null());

    // IPv4-mapped 127.0.0.1, 16 bytes — accepted.
    let v4mapped: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
    let st = unsafe { quic::pc_quic_set_peer_addr(q, v4mapped.as_ptr(), 16, 4433) };
    assert_eq!(st, PcStatus::Ok);

    // 4 bytes (a raw IPv4 address) — rejected; IPv6 form required.
    let v4: [u8; 4] = [127, 0, 0, 1];
    let st = unsafe { quic::pc_quic_set_peer_addr(q, v4.as_ptr(), 4, 4433) };
    assert_eq!(st, PcStatus::Unsupported);

    // 0 length is treated as an empty slice → can't fit into [u8; 16].
    let st = unsafe { quic::pc_quic_set_peer_addr(q, core::ptr::null(), 0, 4433) };
    assert_eq!(st, PcStatus::Unsupported);

    // NULL pointer with non-zero length → NullPointer.
    let st = unsafe { quic::pc_quic_set_peer_addr(q, core::ptr::null(), 16, 4433) };
    assert_eq!(st, PcStatus::NullPointer);

    unsafe { quic::pc_quic_free(q) };
    unsafe { quic::pc_quic_cfg_free(cfg) };
}

/// The transport-parameter setters take a `uint64_t` but the parameters
/// are QUIC varints: a value above `2^62 − 1` used to trip a debug assert
/// (a caught panic, `PC_INTERNAL`) or be silently clamped at encoding time
/// in release. They now refuse it with `PC_UNSUPPORTED`; the stream-count
/// limit is tighter still (`2^60`, RFC 9000 §18.2).
#[test]
fn quic_cfg_setters_reject_values_past_the_varint_range() {
    let cfg = quic::pc_quic_cfg_new(0);
    assert!(!cfg.is_null());
    const VARINT_MAX: u64 = (1 << 62) - 1;
    const STREAMS_MAX: u64 = 1 << 60;
    type Setter = unsafe extern "C" fn(*mut quic::PcQuicCfg, u64) -> PcStatus;
    let varint_setters: [(&str, Setter); 3] = [
        (
            "max_idle_timeout_ms",
            quic::pc_quic_cfg_set_max_idle_timeout_ms,
        ),
        ("initial_max_data", quic::pc_quic_cfg_set_initial_max_data),
        (
            "max_datagram_frame_size",
            quic::pc_quic_cfg_set_max_datagram_frame_size,
        ),
    ];
    for (name, set) in varint_setters {
        assert_eq!(
            unsafe { set(cfg, VARINT_MAX) },
            PcStatus::Ok,
            "{name} at the limit"
        );
        assert_eq!(
            unsafe { set(cfg, VARINT_MAX + 1) },
            PcStatus::Unsupported,
            "{name} past the limit"
        );
        assert_eq!(
            unsafe { set(cfg, u64::MAX) },
            PcStatus::Unsupported,
            "{name} u64::MAX"
        );
    }
    let set = quic::pc_quic_cfg_set_initial_max_streams_bidi;
    assert_eq!(unsafe { set(cfg, STREAMS_MAX) }, PcStatus::Ok);
    assert_eq!(unsafe { set(cfg, STREAMS_MAX + 1) }, PcStatus::Unsupported);
    assert_eq!(unsafe { set(cfg, VARINT_MAX) }, PcStatus::Unsupported);
    unsafe { quic::pc_quic_cfg_free(cfg) };
}

/// `pc_mldsa_verify` must honour the caller-pinned parameter set: a key of a
/// different set must be rejected with `Unsupported`, never verified under
/// the set the SPKI happens to declare.
#[test]
fn mldsa_verify_rejects_set_mismatch() {
    let k = mldsa::pc_mldsa_generate(mldsa::set_id::ML_DSA_44);
    assert!(!k.is_null());

    let msg = b"mldsa set pinning";
    let sig = read_out(|o, l| unsafe { mldsa::pc_mldsa_sign(k, msg.as_ptr(), msg.len(), o, l) });

    let pub_pem = read_out(|o, l| unsafe { mldsa::pc_mldsa_public_to_pem(k, o, l) });
    let spki = pem_decode(core::str::from_utf8(&pub_pem).unwrap(), "PUBLIC KEY").unwrap();

    // Matching set verifies.
    let st = unsafe {
        mldsa::pc_mldsa_verify(
            mldsa::set_id::ML_DSA_44,
            spki.as_ptr(),
            spki.len(),
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            sig.len(),
        )
    };
    assert_eq!(st, PcStatus::Ok);

    // A 44-key must NOT satisfy a caller demanding 65 or 87 — and an unknown
    // set id must be rejected too.
    for set in [mldsa::set_id::ML_DSA_65, mldsa::set_id::ML_DSA_87, 999] {
        let st = unsafe {
            mldsa::pc_mldsa_verify(
                set,
                spki.as_ptr(),
                spki.len(),
                msg.as_ptr(),
                msg.len(),
                sig.as_ptr(),
                sig.len(),
            )
        };
        assert_eq!(
            st,
            PcStatus::Unsupported,
            "set {set} must not verify under a 44 key"
        );
    }

    unsafe { mldsa::pc_mldsa_free(k) };
}

// ---- Stateful hash-based signing: a size query must not burn a key ---------

#[test]
fn lms_sign_size_query_does_not_burn_a_key() {
    let msg = b"lms size-query message";
    // Every LM-OTS width, smallest tree (H5) — validates the length formula
    // across all four `p` values.
    for ots in [1i32, 2, 3, 4] {
        let k = lms::pc_lms_generate(5 /* SHA256_M32_H5 */, ots);
        assert!(!k.is_null());
        let state = |k| read_out(|o, l| unsafe { lms::pc_lms_private_to_bytes(k, o, l) });
        let before = state(k);

        // Size query (capacity 0): reports the length, advances nothing.
        let mut need = 0usize;
        let st = unsafe {
            lms::pc_lms_sign(k, msg.as_ptr(), msg.len(), core::ptr::null_mut(), &mut need)
        };
        assert_eq!(st, PcStatus::BufferTooSmall);
        assert!(need > 0);
        assert_eq!(
            before,
            state(k),
            "size query must not consume a one-time key"
        );

        // Too-small buffer: same.
        let mut small = vec![0u8; need - 1];
        let mut cap = small.len();
        let st =
            unsafe { lms::pc_lms_sign(k, msg.as_ptr(), msg.len(), small.as_mut_ptr(), &mut cap) };
        assert_eq!(st, PcStatus::BufferTooSmall);
        assert_eq!(cap, need);
        assert_eq!(
            before,
            state(k),
            "too-small sign must not consume a one-time key"
        );

        // Full sign: the predicted length must match the actual encoding.
        let mut sig = vec![0u8; need];
        let mut cap = need;
        let st =
            unsafe { lms::pc_lms_sign(k, msg.as_ptr(), msg.len(), sig.as_mut_ptr(), &mut cap) };
        assert_eq!(st, PcStatus::Ok);
        assert_eq!(
            cap, need,
            "predicted LMS signature length != actual (ots {ots})"
        );
        assert_ne!(before, state(k), "successful sign must advance the state");

        // And it verifies.
        let pk = read_out(|o, l| unsafe { lms::pc_lms_public_to_bytes(k, o, l) });
        let st = unsafe {
            lms::pc_lms_verify(
                pk.as_ptr(),
                pk.len(),
                msg.as_ptr(),
                msg.len(),
                sig.as_ptr(),
                cap,
            )
        };
        assert_eq!(st, PcStatus::Ok);
        unsafe { lms::pc_lms_free(k) };
    }
}

#[test]
fn hss_sign_size_query_does_not_burn_a_key() {
    let msg = b"hss size-query message";
    // Single-level and multi-level (which appends the signed child public key).
    for levels in [1usize, 2] {
        let k = lms::pc_hss_generate(levels, 5 /* H5 */, 3 /* W4 */);
        assert!(!k.is_null());
        let state = |k| read_out(|o, l| unsafe { lms::pc_hss_private_to_bytes(k, o, l) });
        let before = state(k);

        let mut need = 0usize;
        let st = unsafe {
            lms::pc_hss_sign(k, msg.as_ptr(), msg.len(), core::ptr::null_mut(), &mut need)
        };
        assert_eq!(st, PcStatus::BufferTooSmall);
        assert!(need > 0);
        assert_eq!(
            before,
            state(k),
            "size query must not consume a one-time key"
        );

        let mut small = vec![0u8; need - 1];
        let mut cap = small.len();
        let st =
            unsafe { lms::pc_hss_sign(k, msg.as_ptr(), msg.len(), small.as_mut_ptr(), &mut cap) };
        assert_eq!(st, PcStatus::BufferTooSmall);
        assert_eq!(cap, need);
        assert_eq!(
            before,
            state(k),
            "too-small sign must not consume a one-time key"
        );

        let mut sig = vec![0u8; need];
        let mut cap = need;
        let st =
            unsafe { lms::pc_hss_sign(k, msg.as_ptr(), msg.len(), sig.as_mut_ptr(), &mut cap) };
        assert_eq!(st, PcStatus::Ok);
        assert_eq!(
            cap, need,
            "predicted HSS signature length != actual (L = {levels})"
        );
        assert_ne!(before, state(k), "successful sign must advance the state");

        let pk = read_out(|o, l| unsafe { lms::pc_hss_public_to_bytes(k, o, l) });
        let st = unsafe {
            lms::pc_hss_verify(
                pk.as_ptr(),
                pk.len(),
                msg.as_ptr(),
                msg.len(),
                sig.as_ptr(),
                cap,
            )
        };
        assert_eq!(st, PcStatus::Ok);
        unsafe { lms::pc_hss_free(k) };
    }
}

/// The cached serializations load through the same `*_from_bytes`, carry the
/// same state (the plain serialization of the reloaded handle is identical),
/// and the reloaded handle signs verifiably. The plain form is unaffected.
#[test]
fn lms_hss_cached_serialization_roundtrip() {
    let msg = b"cached-form message";

    let k = lms::pc_lms_generate(5 /* H5 */, 4 /* W8 */);
    assert!(!k.is_null());
    let mut sig = vec![0u8; 4096];
    let mut cap = sig.len();
    let st = unsafe { lms::pc_lms_sign(k, msg.as_ptr(), msg.len(), sig.as_mut_ptr(), &mut cap) };
    assert_eq!(st, PcStatus::Ok);
    let plain = read_out(|o, l| unsafe { lms::pc_lms_private_to_bytes(k, o, l) });
    let cached = read_out(|o, l| unsafe { lms::pc_lms_private_to_bytes_with_cache(k, o, l) });
    assert_eq!(plain.len(), 92, "plain LMS form is unchanged");
    assert_eq!(&cached[..4], b"LMC1");
    // 4 magic + 92 + 1 flag + (4 + 63 nodes * 32) cache + 32 tag.
    assert_eq!(cached.len(), 4 + 92 + 1 + 4 + 63 * 32 + 32);
    let pk = read_out(|o, l| unsafe { lms::pc_lms_public_to_bytes(k, o, l) });
    unsafe { lms::pc_lms_free(k) };

    let k2 = unsafe { lms::pc_lms_from_bytes(cached.as_ptr(), cached.len()) };
    assert!(!k2.is_null(), "cached form must load");
    assert_eq!(
        read_out(|o, l| unsafe { lms::pc_lms_private_to_bytes(k2, o, l) }),
        plain,
        "state survives the cached form"
    );
    let mut cap = sig.len();
    let st = unsafe { lms::pc_lms_sign(k2, msg.as_ptr(), msg.len(), sig.as_mut_ptr(), &mut cap) };
    assert_eq!(st, PcStatus::Ok);
    assert_eq!(u32::from_be_bytes(sig[..4].try_into().unwrap()), 1);
    let st = unsafe {
        lms::pc_lms_verify(
            pk.as_ptr(),
            pk.len(),
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            cap,
        )
    };
    assert_eq!(st, PcStatus::Ok);
    unsafe { lms::pc_lms_free(k2) };
    // A flipped cache byte is refused.
    let mut bad = cached.clone();
    bad[4 + 92 + 1 + 4 + 40] ^= 1;
    assert!(unsafe { lms::pc_lms_from_bytes(bad.as_ptr(), bad.len()) }.is_null());

    let h = lms::pc_hss_generate(2, 5 /* H5 */, 3 /* W4 */);
    assert!(!h.is_null());
    let plain = read_out(|o, l| unsafe { lms::pc_hss_private_to_bytes(h, o, l) });
    let cached = read_out(|o, l| unsafe { lms::pc_hss_private_to_bytes_with_cache(h, o, l) });
    assert_eq!(&plain[..4], b"HSS3");
    assert_eq!(&cached[..4], b"HSS4");
    assert_eq!(cached.len(), plain.len() + 2 * (1 + 4 + 63 * 32));
    let pk = read_out(|o, l| unsafe { lms::pc_hss_public_to_bytes(h, o, l) });
    unsafe { lms::pc_hss_free(h) };

    let h2 = unsafe { lms::pc_hss_from_bytes(cached.as_ptr(), cached.len()) };
    assert!(!h2.is_null(), "cached HSS form must load");
    assert_eq!(
        read_out(|o, l| unsafe { lms::pc_hss_private_to_bytes(h2, o, l) }),
        plain
    );
    let mut sig = vec![0u8; 8192];
    let mut cap = sig.len();
    let st = unsafe { lms::pc_hss_sign(h2, msg.as_ptr(), msg.len(), sig.as_mut_ptr(), &mut cap) };
    assert_eq!(st, PcStatus::Ok);
    let st = unsafe {
        lms::pc_hss_verify(
            pk.as_ptr(),
            pk.len(),
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            cap,
        )
    };
    assert_eq!(st, PcStatus::Ok);
    unsafe { lms::pc_hss_free(h2) };
}

#[test]
fn xmss_sign_size_query_does_not_burn_a_key() {
    let msg = b"xmss size-query message";
    let k = xmss::pc_xmss_generate(1 /* XMSS-SHA2_10_256 */);
    assert!(!k.is_null());
    let state = |k| read_out(|o, l| unsafe { xmss::pc_xmss_private_to_bytes(k, o, l) });
    let before = state(k);

    let mut need = 0usize;
    let st =
        unsafe { xmss::pc_xmss_sign(k, msg.as_ptr(), msg.len(), core::ptr::null_mut(), &mut need) };
    assert_eq!(st, PcStatus::BufferTooSmall);
    assert!(need > 0);
    assert_eq!(
        before,
        state(k),
        "size query must not consume a one-time key"
    );

    let mut small = vec![0u8; need - 1];
    let mut cap = small.len();
    let st =
        unsafe { xmss::pc_xmss_sign(k, msg.as_ptr(), msg.len(), small.as_mut_ptr(), &mut cap) };
    assert_eq!(st, PcStatus::BufferTooSmall);
    assert_eq!(cap, need);
    assert_eq!(
        before,
        state(k),
        "too-small sign must not consume a one-time key"
    );

    let mut sig = vec![0u8; need];
    let mut cap = need;
    let st = unsafe { xmss::pc_xmss_sign(k, msg.as_ptr(), msg.len(), sig.as_mut_ptr(), &mut cap) };
    assert_eq!(st, PcStatus::Ok);
    assert_eq!(cap, need, "predicted XMSS signature length != actual");
    assert_ne!(before, state(k), "successful sign must advance the state");

    let pk = read_out(|o, l| unsafe { xmss::pc_xmss_public_to_bytes(k, o, l) });
    let st = unsafe {
        xmss::pc_xmss_verify(
            pk.as_ptr(),
            pk.len(),
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            cap,
        )
    };
    assert_eq!(st, PcStatus::Ok);
    unsafe { xmss::pc_xmss_free(k) };
}

#[test]
fn xmssmt_sign_size_query_does_not_burn_a_key() {
    let msg = b"xmssmt size-query message";
    let k = xmss::pc_xmssmt_generate(1 /* XMSSMT-SHA2_20/2_256 */);
    assert!(!k.is_null());
    let state = |k| read_out(|o, l| unsafe { xmss::pc_xmssmt_private_to_bytes(k, o, l) });
    let before = state(k);

    let mut need = 0usize;
    let st = unsafe {
        xmss::pc_xmssmt_sign(k, msg.as_ptr(), msg.len(), core::ptr::null_mut(), &mut need)
    };
    assert_eq!(st, PcStatus::BufferTooSmall);
    assert!(need > 0);
    assert_eq!(
        before,
        state(k),
        "size query must not consume a one-time key"
    );

    let mut small = vec![0u8; need - 1];
    let mut cap = small.len();
    let st =
        unsafe { xmss::pc_xmssmt_sign(k, msg.as_ptr(), msg.len(), small.as_mut_ptr(), &mut cap) };
    assert_eq!(st, PcStatus::BufferTooSmall);
    assert_eq!(cap, need);
    assert_eq!(
        before,
        state(k),
        "too-small sign must not consume a one-time key"
    );

    let mut sig = vec![0u8; need];
    let mut cap = need;
    let st =
        unsafe { xmss::pc_xmssmt_sign(k, msg.as_ptr(), msg.len(), sig.as_mut_ptr(), &mut cap) };
    assert_eq!(st, PcStatus::Ok);
    assert_eq!(cap, need, "predicted XMSS^MT signature length != actual");
    assert_ne!(before, state(k), "successful sign must advance the state");

    let pk = read_out(|o, l| unsafe { xmss::pc_xmssmt_public_to_bytes(k, o, l) });
    let st = unsafe {
        xmss::pc_xmssmt_verify(
            pk.as_ptr(),
            pk.len(),
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            cap,
        )
    };
    assert_eq!(st, PcStatus::Ok);
    unsafe { xmss::pc_xmssmt_free(k) };
}

// ---- Non-destructive dequeue (pop / recv must survive BufferTooSmall) ------

/// Generates a P-256 self-signed certificate + key as `(chain_pem, key_pem)`.
fn loopback_identity() -> (alloc::string::String, alloc::string::String) {
    use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    let mut rng =
        crate::rng::HmacDrbg::<crate::hash::Sha256>::new(b"ffi-loopback-identity", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
    let name = DistinguishedName::common_name("loopback.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2044, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        false,
        &["loopback.example"],
    )
    .unwrap();
    (cert.to_pem(), key.to_sec1_pem())
}

/// Drains every pending wire chunk from `from` and feeds it to `to`, always
/// size-querying (capacity 0) before reading. The regression mode under test
/// is that the size query itself used to discard the chunk.
unsafe fn pump_wire(from: *mut tls::PcTls, to: *mut tls::PcTls) {
    loop {
        let mut len = 0usize;
        let st = unsafe { tls::pc_tls_pop(from, core::ptr::null_mut(), &mut len) };
        if st == PcStatus::Ok {
            assert_eq!(len, 0);
            break;
        }
        assert_eq!(st, PcStatus::BufferTooSmall);
        assert!(len > 0);
        let mut buf = vec![0u8; len];
        let mut cap = len;
        let st = unsafe { tls::pc_tls_pop(from, buf.as_mut_ptr(), &mut cap) };
        assert_eq!(st, PcStatus::Ok);
        assert_eq!(cap, len, "retry must deliver exactly the queried bytes");
        let mut consumed = 0usize;
        let st = unsafe { tls::pc_tls_feed(to, buf.as_ptr(), cap, &mut consumed) };
        assert_eq!(st, PcStatus::Ok);
        assert_eq!(consumed, cap);
    }
}

/// A private key that parses fine but belongs to a different pair than the
/// leaf certificate must be refused at `set_certificate` time with the
/// dedicated `KeyMismatch` status (TLS and QUIC configs alike), not accepted
/// and left for the peer to reject after a handshake.
#[test]
fn set_certificate_rejects_key_from_a_different_pair() {
    use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
    let (chain_pem, key_pem) = loopback_identity();
    let mut rng = crate::rng::HmacDrbg::<crate::hash::Sha256>::new(b"ffi-other-key", b"n", &[]);
    let other_pem = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng).to_sec1_pem();

    let scfg = tls::pc_tls_cfg_new(1 /* server */, 0x0304);
    assert!(!scfg.is_null());
    let st = unsafe {
        tls::pc_tls_cfg_set_certificate(
            scfg,
            chain_pem.as_ptr(),
            chain_pem.len(),
            other_pem.as_ptr(),
            other_pem.len(),
        )
    };
    assert_eq!(st, PcStatus::KeyMismatch);
    // The matching key is still accepted on the same cfg afterwards.
    let st = unsafe {
        tls::pc_tls_cfg_set_certificate(
            scfg,
            chain_pem.as_ptr(),
            chain_pem.len(),
            key_pem.as_ptr(),
            key_pem.len(),
        )
    };
    assert_eq!(st, PcStatus::Ok);
    unsafe { tls::pc_tls_cfg_free(scfg) };

    let qcfg = quic::pc_quic_cfg_new(1 /* server */);
    assert!(!qcfg.is_null());
    let st = unsafe {
        quic::pc_quic_cfg_set_certificate(
            qcfg,
            chain_pem.as_ptr(),
            chain_pem.len(),
            other_pem.as_ptr(),
            other_pem.len(),
        )
    };
    assert_eq!(st, PcStatus::KeyMismatch);
    let st = unsafe {
        quic::pc_quic_cfg_set_certificate(
            qcfg,
            chain_pem.as_ptr(),
            chain_pem.len(),
            key_pem.as_ptr(),
            key_pem.len(),
        )
    };
    assert_eq!(st, PcStatus::Ok);
    unsafe { quic::pc_quic_cfg_free(qcfg) };
}

/// An EC private key in the PKCS#8 envelope (`-----BEGIN PRIVATE KEY-----`,
/// the default output of `openssl genpkey -algorithm EC` and `openssl pkey`)
/// must be accepted by `set_certificate` on both the TLS and QUIC configs.
/// Only the SEC1 `EC PRIVATE KEY` form used to be recognised, so the most
/// common EC key file on disk was refused as `BadEncoding`.
#[test]
fn set_certificate_accepts_pkcs8_ec_key() {
    use crate::ec::BoxedEcdsaPrivateKey;
    let (chain_pem, sec1_pem) = loopback_identity();
    let pkcs8_pem = BoxedEcdsaPrivateKey::from_sec1_pem(&sec1_pem)
        .unwrap()
        .to_pkcs8_pem();
    assert!(pkcs8_pem.starts_with("-----BEGIN PRIVATE KEY-----"));

    let scfg = tls::pc_tls_cfg_new(1 /* server */, 0x0304);
    assert!(!scfg.is_null());
    let st = unsafe {
        tls::pc_tls_cfg_set_certificate(
            scfg,
            chain_pem.as_ptr(),
            chain_pem.len(),
            pkcs8_pem.as_ptr(),
            pkcs8_pem.len(),
        )
    };
    assert_eq!(st, PcStatus::Ok);
    // The resulting config is complete: a server connection materialises.
    let tls = unsafe { tls::pc_tls_new(scfg) };
    assert!(!tls.is_null());
    unsafe { tls::pc_tls_free(tls) };
    unsafe { tls::pc_tls_cfg_free(scfg) };

    let qcfg = quic::pc_quic_cfg_new(1 /* server */);
    assert!(!qcfg.is_null());
    let st = unsafe {
        quic::pc_quic_cfg_set_certificate(
            qcfg,
            chain_pem.as_ptr(),
            chain_pem.len(),
            pkcs8_pem.as_ptr(),
            pkcs8_pem.len(),
        )
    };
    assert_eq!(st, PcStatus::Ok);
    unsafe { quic::pc_quic_cfg_free(qcfg) };
}

#[test]
fn tls_pop_and_recv_too_small_are_non_destructive() {
    let (chain_pem, key_pem) = loopback_identity();

    let scfg = tls::pc_tls_cfg_new(1 /* server */, 0x0304);
    assert!(!scfg.is_null());
    let st = unsafe {
        tls::pc_tls_cfg_set_certificate(
            scfg,
            chain_pem.as_ptr(),
            chain_pem.len(),
            key_pem.as_ptr(),
            key_pem.len(),
        )
    };
    assert_eq!(st, PcStatus::Ok);
    let server = unsafe { tls::pc_tls_new(scfg) };
    unsafe { tls::pc_tls_cfg_free(scfg) };
    assert!(!server.is_null());

    let ccfg = tls::pc_tls_cfg_new(0 /* client */, 0x0304);
    assert!(!ccfg.is_null());
    unsafe {
        assert_eq!(
            tls::pc_tls_cfg_set_verify_certificates(ccfg, 0),
            PcStatus::Ok
        );
        let sni = b"loopback.example\0";
        assert_eq!(
            tls::pc_tls_cfg_set_server_name(ccfg, sni.as_ptr() as *const core::ffi::c_char),
            PcStatus::Ok
        );
    }
    let client = unsafe { tls::pc_tls_new(ccfg) };
    unsafe { tls::pc_tls_cfg_free(ccfg) };
    assert!(!client.is_null());

    // Drive the handshake to completion, size-querying before every pop.
    // Before the fix, the very first query discarded the ClientHello and the
    // handshake could never complete.
    for _ in 0..20 {
        unsafe {
            let _ = tls::pc_tls_handshake(client);
            pump_wire(client, server);
            let _ = tls::pc_tls_handshake(server);
            pump_wire(server, client);
        }
        if unsafe { tls::pc_tls_is_handshake_complete(client) } == 1
            && unsafe { tls::pc_tls_is_handshake_complete(server) } == 1
        {
            break;
        }
    }
    assert_eq!(unsafe { tls::pc_tls_is_handshake_complete(client) }, 1);
    assert_eq!(unsafe { tls::pc_tls_is_handshake_complete(server) }, 1);

    // An invalid query while empty must not delay the next delivery.
    assert_eq!(
        unsafe { tls::pc_tls_recv(client, core::ptr::null_mut(), core::ptr::null_mut()) },
        PcStatus::NullPointer
    );

    // Server -> client application data.
    let msg = b"pop/recv must not eat plaintext";
    let st = unsafe { tls::pc_tls_send(server, msg.as_ptr(), msg.len()) };
    assert_eq!(st, PcStatus::Ok);
    unsafe { pump_wire(server, client) };

    // 1. Size query with zero capacity reports the length, destroys nothing.
    let mut need = 0usize;
    let st = unsafe { tls::pc_tls_recv(client, core::ptr::null_mut(), &mut need) };
    assert_eq!(st, PcStatus::BufferTooSmall);
    assert_eq!(need, msg.len());

    // 2. Too-small buffer: still BufferTooSmall, still nothing lost.
    let mut small = [0u8; 1];
    let mut cap = small.len();
    let st = unsafe { tls::pc_tls_recv(client, small.as_mut_ptr(), &mut cap) };
    assert_eq!(st, PcStatus::BufferTooSmall);
    assert_eq!(cap, msg.len());

    // 3. Full read returns the same bytes.
    let mut buf = vec![0u8; need];
    let mut cap = need;
    let st = unsafe { tls::pc_tls_recv(client, buf.as_mut_ptr(), &mut cap) };
    assert_eq!(st, PcStatus::Ok);
    assert_eq!(&buf[..cap], msg);

    // 4. Queue is now empty.
    let mut cap = 0usize;
    let st = unsafe { tls::pc_tls_recv(client, core::ptr::null_mut(), &mut cap) };
    assert_eq!(st, PcStatus::Ok);
    assert_eq!(cap, 0);

    unsafe {
        tls::pc_tls_free(client);
        tls::pc_tls_free(server);
    }
}

/// The C ABI close surface: `pc_quic_close` before any close is reported as
/// `PC_WANT_READ`, then reports the local application close it queued, and
/// `pc_quic_close_info` size-queries its reason phrase non-destructively.
#[test]
fn quic_close_info_reports_local_application_close() {
    let cfg = quic::pc_quic_cfg_new(0 /* client */);
    assert!(!cfg.is_null());
    unsafe {
        assert_eq!(
            quic::pc_quic_cfg_set_verify_certificates(cfg, 0),
            PcStatus::Ok
        );
        let sni = b"loopback.example\0";
        assert_eq!(
            quic::pc_quic_cfg_set_server_name(cfg, sni.as_ptr() as *const core::ffi::c_char),
            PcStatus::Ok
        );
    }
    set_test_alpn(cfg);
    let q = unsafe { quic::pc_quic_new(cfg) };
    unsafe { quic::pc_quic_cfg_free(cfg) };
    assert!(!q.is_null());

    // Live connection: nothing to report yet.
    let (mut code, mut initiator, mut is_app, mut rlen) = (0u64, 0i32, 0i32, 0usize);
    let st = unsafe {
        quic::pc_quic_close_info(
            q,
            &mut code,
            &mut initiator,
            &mut is_app,
            core::ptr::null_mut(),
            &mut rlen,
        )
    };
    assert_eq!(st, PcStatus::WantRead);

    let mut closed = -1i32;
    assert_eq!(
        unsafe { quic::pc_quic_is_closed(q, &mut closed) },
        PcStatus::Ok
    );
    assert_eq!(closed, 0);

    let reason = b"shutting down";
    assert_eq!(
        unsafe { quic::pc_quic_close(q, 0x1234, reason.as_ptr(), reason.len()) },
        PcStatus::Ok
    );

    // Size query first — non-destructive, like pc_quic_pop_datagram.
    let mut rlen = 0usize;
    let st = unsafe {
        quic::pc_quic_close_info(
            q,
            &mut code,
            &mut initiator,
            &mut is_app,
            core::ptr::null_mut(),
            &mut rlen,
        )
    };
    assert_eq!(st, PcStatus::BufferTooSmall);
    assert_eq!(rlen, reason.len());

    let mut buf = vec![0u8; rlen];
    let mut cap = rlen;
    let st = unsafe {
        quic::pc_quic_close_info(
            q,
            &mut code,
            &mut initiator,
            &mut is_app,
            buf.as_mut_ptr(),
            &mut cap,
        )
    };
    assert_eq!(st, PcStatus::Ok);
    assert_eq!(&buf[..cap], reason);
    assert_eq!(code, 0x1234);
    assert_eq!(initiator, 0, "locally initiated");
    assert_eq!(is_app, 1, "application close");

    unsafe { quic::pc_quic_free(q) };
}

#[test]
fn quic_pop_datagram_too_small_is_non_destructive() {
    let cfg = quic::pc_quic_cfg_new(0 /* client */);
    assert!(!cfg.is_null());
    unsafe {
        assert_eq!(
            quic::pc_quic_cfg_set_verify_certificates(cfg, 0),
            PcStatus::Ok
        );
        let sni = b"loopback.example\0";
        assert_eq!(
            quic::pc_quic_cfg_set_server_name(cfg, sni.as_ptr() as *const core::ffi::c_char),
            PcStatus::Ok
        );
    }
    set_test_alpn(cfg);
    let q = unsafe { quic::pc_quic_new(cfg) };
    unsafe { quic::pc_quic_cfg_free(cfg) };
    assert!(!q.is_null());

    // The first pop assembles the client's Initial flight (irreversibly, on
    // the engine side). Size-query it: before the fix this discarded the
    // datagram outright.
    let mut need = 0usize;
    let st = unsafe { quic::pc_quic_pop_datagram(q, core::ptr::null_mut(), &mut need) };
    assert_eq!(st, PcStatus::BufferTooSmall);
    assert!(need > 0);

    // Too-small retry must not lose the datagram either.
    let mut small = [0u8; 8];
    let mut cap = small.len();
    let st = unsafe { quic::pc_quic_pop_datagram(q, small.as_mut_ptr(), &mut cap) };
    assert_eq!(st, PcStatus::BufferTooSmall);
    assert_eq!(cap, need);

    // Full read delivers the same (sized) datagram: a QUIC long-header packet.
    let mut buf = vec![0u8; need];
    let mut cap = need;
    let st = unsafe { quic::pc_quic_pop_datagram(q, buf.as_mut_ptr(), &mut cap) };
    assert_eq!(st, PcStatus::Ok);
    assert_eq!(cap, need);
    assert_ne!(buf[0] & 0x80, 0, "expected a long-header packet");

    unsafe { quic::pc_quic_free(q) };
}

#[test]
fn buffer_too_small_reports_length() {
    let msg = b"abc";
    let mut len = 0usize;
    let st = unsafe {
        hash::pc_digest(
            hash::id::SHA256,
            msg.as_ptr(),
            msg.len(),
            core::ptr::null_mut(),
            &mut len,
        )
    };
    assert_eq!(st, PcStatus::BufferTooSmall);
    assert_eq!(len, 32);
}

// --- Memory-hard KDF cost caps -------------------------------------------
//
// `pc_argon2`/`pc_scrypt` size their working buffer directly from caller-
// supplied cost parameters. Rust reports an allocation failure through
// `handle_alloc_error`, which ABORTS — `guard`'s `catch_unwind` cannot
// intercept that, so an unbounded cost would take the process down with no
// `PcStatus` ever returned, in violation of the module contract ("every entry
// point catches panics"). Since verifying a password hash means re-deriving
// with the cost parameters stored *in the hash string*, those values are
// routinely attacker-influenced. These tests pin the cap: an oversized cost
// must come back as `Unsupported`. If a regression removes the check they do
// not merely fail — the whole test binary dies with SIGABRT, which is also a
// very visible signal.

/// An `m_cost` above the ceiling is rejected rather than aborting the process.
#[test]
fn argon2_rejects_oversized_m_cost() {
    let pw = b"password";
    let salt = b"saltsaltsaltsalt";
    let mut out = [0u8; 32];
    for m_cost in [u32::MAX, u32::MAX / 2, 4 * 1024 * 1024 + 1] {
        let st = unsafe {
            kdf::pc_argon2(
                kdf::argon2_id::ARGON2ID,
                pw.as_ptr(),
                pw.len(),
                salt.as_ptr(),
                salt.len(),
                1,
                m_cost,
                1,
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(
            st,
            PcStatus::Unsupported,
            "m_cost={m_cost} must be rejected, not allocated"
        );
    }
}

/// Ordinary Argon2 parameters still work, so the cap does not intrude on the
/// useful range.
#[test]
fn argon2_accepts_ordinary_cost() {
    let pw = b"password";
    let salt = b"saltsaltsaltsalt";
    let mut out = [0u8; 32];
    let st = unsafe {
        kdf::pc_argon2(
            kdf::argon2_id::ARGON2ID,
            pw.as_ptr(),
            pw.len(),
            salt.as_ptr(),
            salt.len(),
            1,
            64,
            1,
            out.as_mut_ptr(),
            out.len(),
        )
    };
    assert_eq!(st, PcStatus::Ok);
    assert_ne!(out, [0u8; 32]);
}

/// scrypt's working set is `128 * r * n` bytes; combinations above the ceiling
/// are rejected even though RFC 7914 itself permits them (its `r * N < 2^30`
/// bound allows ~128 GiB).
#[test]
fn scrypt_rejects_oversized_cost() {
    let pw = b"password";
    let salt = b"NaCl";
    let mut out = [0u8; 32];
    // (n, r): 2^29 * 128 B = 64 GiB; 2^25 * 8 * 128 B = 32 GiB; 2^26 = 8 GiB.
    for (n, r) in [(1u32 << 29, 1u32), (1u32 << 25, 8u32), (1u32 << 26, 1u32)] {
        let st = unsafe {
            kdf::pc_scrypt(
                pw.as_ptr(),
                pw.len(),
                salt.as_ptr(),
                salt.len(),
                n,
                r,
                1,
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(
            st,
            PcStatus::Unsupported,
            "scrypt n={n} r={r} must be rejected, not allocated"
        );
    }
}

/// The cost accounting must not overflow. `128 * r * n` reaches ~2^71 for `r`
/// near `u32::MAX` and `n = 2^31`, so computing it in `u64` would wrap in
/// release to a small value, sail past the ceiling, and reach the very
/// allocation the cap exists to prevent. `p` counts too: scrypt's first PBKDF2
/// expansion allocates `128 * r * p` bytes on top of the `V` array.
#[test]
fn scrypt_cost_check_does_not_overflow() {
    let pw = b"password";
    let salt = b"NaCl";
    let mut out = [0u8; 32];
    for (n, r, p) in [
        (1u32 << 31, u32::MAX, 1u32),
        (1u32 << 31, 1, u32::MAX),
        (2, u32::MAX, u32::MAX),
        (1u32 << 30, 0x0010_0000, 1),
    ] {
        let st = unsafe {
            kdf::pc_scrypt(
                pw.as_ptr(),
                pw.len(),
                salt.as_ptr(),
                salt.len(),
                n,
                r,
                p,
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(
            st,
            PcStatus::Unsupported,
            "scrypt n={n} r={r} p={p} must be rejected, not allocated"
        );
    }
}

/// `r == 0` is degenerate (zero-sized working set) and must be rejected up
/// front rather than reaching the implementation.
#[test]
fn scrypt_rejects_zero_r() {
    let pw = b"password";
    let salt = b"NaCl";
    let mut out = [0u8; 32];
    let st = unsafe {
        kdf::pc_scrypt(
            pw.as_ptr(),
            pw.len(),
            salt.as_ptr(),
            salt.len(),
            16,
            0,
            1,
            out.as_mut_ptr(),
            out.len(),
        )
    };
    assert_eq!(st, PcStatus::Unsupported);
}

/// Ordinary scrypt parameters still work (RFC 7914 §11, second vector).
#[test]
fn scrypt_accepts_ordinary_cost() {
    let pw = b"password";
    let salt = b"NaCl";
    let mut out = [0u8; 64];
    let st = unsafe {
        kdf::pc_scrypt(
            pw.as_ptr(),
            pw.len(),
            salt.as_ptr(),
            salt.len(),
            1024,
            8,
            16,
            out.as_mut_ptr(),
            out.len(),
        )
    };
    assert_eq!(st, PcStatus::Ok);
    assert_eq!(out[..4], [0xfd, 0xba, 0xbe, 0x1c]);
}

// --- X25519/X448 scrub the caller's private scalar ------------------------
//
// The entry points copy the caller's scalar into a stack array (`[u8; N]` is
// `Copy`, so `from_bytes` leaves a second copy behind) and must wipe it before
// returning — the treatment the shared secret already gets, applied to the more
// valuable secret. There is no portable way to inspect a dead stack frame, so
// these tests pin the observable half of the contract: the wipe targets the
// FFI's private copy and never the caller's own buffer, and the operations
// still produce the right answers. The wipe itself is reviewed in
// `src/ffi/x25519.rs`.

/// RFC 7748 §6.1 test vector: the X25519 shared secret is computed correctly
/// and the caller's scalar buffer is not disturbed by the internal wipe.
#[test]
fn x25519_preserves_caller_scalar_and_matches_rfc7748() {
    // Alice's private key / Bob's public key (RFC 7748 §6.1).
    let alice_sk: [u8; 32] = [
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66,
        0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9,
        0x2c, 0x2a,
    ];
    let bob_pk: [u8; 32] = [
        0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35,
        0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88,
        0x2b, 0x4f,
    ];
    let expect: [u8; 32] = [
        0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f,
        0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16,
        0x17, 0x42,
    ];
    let mut out = [0u8; 32];
    let st = unsafe { x25519::pc_x25519(alice_sk.as_ptr(), bob_pk.as_ptr(), out.as_mut_ptr()) };
    assert_eq!(st, PcStatus::Ok);
    assert_eq!(out, expect);
    assert_eq!(
        alice_sk[0], 0x77,
        "pc_x25519 must not scrub the caller's own scalar buffer"
    );

    // Public-key derivation takes the same copy-and-wipe path.
    let mut pk = [0u8; 32];
    let st = unsafe { x25519::pc_x25519_public(alice_sk.as_ptr(), pk.as_mut_ptr()) };
    assert_eq!(st, PcStatus::Ok);
    assert_eq!(alice_sk[0], 0x77);
    assert_ne!(pk, [0u8; 32]);
}

/// The X448 path mirrors X25519: agreement still round-trips and the caller's
/// scalar survives.
#[test]
fn x448_preserves_caller_scalar_and_agrees() {
    let a_sk = [0x11u8; 56];
    let b_sk = [0x22u8; 56];
    let (mut a_pk, mut b_pk) = ([0u8; 56], [0u8; 56]);
    assert_eq!(
        unsafe { x25519::pc_x448_public(a_sk.as_ptr(), a_pk.as_mut_ptr()) },
        PcStatus::Ok
    );
    assert_eq!(
        unsafe { x25519::pc_x448_public(b_sk.as_ptr(), b_pk.as_mut_ptr()) },
        PcStatus::Ok
    );
    let (mut ss1, mut ss2) = ([0u8; 56], [0u8; 56]);
    assert_eq!(
        unsafe { x25519::pc_x448(a_sk.as_ptr(), b_pk.as_ptr(), ss1.as_mut_ptr()) },
        PcStatus::Ok
    );
    assert_eq!(
        unsafe { x25519::pc_x448(b_sk.as_ptr(), a_pk.as_ptr(), ss2.as_mut_ptr()) },
        PcStatus::Ok
    );
    assert_eq!(ss1, ss2);
    assert_ne!(ss1, [0u8; 56]);
    assert_eq!(a_sk, [0x11u8; 56], "caller's scalar buffer must be intact");
    assert_eq!(b_sk, [0x22u8; 56], "caller's scalar buffer must be intact");
}

// ---- FC-1 / FC-2 / FC-6 / FC-7 (audit 2026-09) -----------------------------

/// Builds a DTLS server cfg holding the loopback identity (no cookie
/// settings applied). Caller frees.
fn dtls_server_cfg(version: i32) -> *mut tls::PcTlsCfg {
    let (chain_pem, key_pem) = loopback_identity();
    let scfg = tls::pc_tls_cfg_new(1 /* server */, version);
    assert!(!scfg.is_null());
    let st = unsafe {
        tls::pc_tls_cfg_set_certificate(
            scfg,
            chain_pem.as_ptr(),
            chain_pem.len(),
            key_pem.as_ptr(),
            key_pem.len(),
        )
    };
    assert_eq!(st, PcStatus::Ok);
    scfg
}

/// FC-1: a DTLS server that keeps the (default) cookie exchange needs both
/// the secret and the peer address; the FFI previously accepted the config
/// and then failed every first ClientHello with a bare `Internal`.
#[test]
fn dtls_cookie_server_requires_secret_and_peer_addr() {
    let scfg = dtls_server_cfg(0xFEFD_u32 as i32);

    // Neither secret nor address: rejected by name, and pc_tls_new is NULL.
    assert_eq!(
        unsafe { tls::pc_tls_cfg_validate(scfg) },
        PcStatus::BadConfig
    );
    assert!(unsafe { tls::pc_tls_new(scfg) }.is_null());

    // Secret but no address (the audit's exact case): still BadConfig.
    let secret = [0x5au8; 32];
    assert_eq!(
        unsafe { tls::pc_dtls_cfg_set_cookie_secret(scfg, secret.as_ptr(), secret.len()) },
        PcStatus::Ok
    );
    assert_eq!(
        unsafe { tls::pc_tls_cfg_validate(scfg) },
        PcStatus::BadConfig
    );
    assert!(unsafe { tls::pc_tls_new(scfg) }.is_null());

    // Address widths other than 4 / 16 are refused; NULL with a length too.
    let five = [1u8; 5];
    assert_eq!(
        unsafe { tls::pc_dtls_cfg_set_peer_addr(scfg, five.as_ptr(), five.len(), 4433) },
        PcStatus::Unsupported
    );
    assert_eq!(
        unsafe { tls::pc_dtls_cfg_set_peer_addr(scfg, core::ptr::null(), 4, 4433) },
        PcStatus::NullPointer
    );
    assert_eq!(
        unsafe { tls::pc_tls_cfg_validate(scfg) },
        PcStatus::BadConfig
    );

    // A 4-byte IPv4 address completes the config.
    let v4 = [127u8, 0, 0, 1];
    assert_eq!(
        unsafe { tls::pc_dtls_cfg_set_peer_addr(scfg, v4.as_ptr(), v4.len(), 4433) },
        PcStatus::Ok
    );
    assert_eq!(unsafe { tls::pc_tls_cfg_validate(scfg) }, PcStatus::Ok);
    let server = unsafe { tls::pc_tls_new(scfg) };
    assert!(!server.is_null());
    unsafe { tls::pc_tls_free(server) };

    // Opting out of cookies removes both requirements.
    let scfg2 = dtls_server_cfg(0xFEFC_u32 as i32);
    assert_eq!(
        unsafe { tls::pc_tls_cfg_validate(scfg2) },
        PcStatus::BadConfig
    );
    assert_eq!(
        unsafe { tls::pc_dtls_cfg_set_no_cookie(scfg2) },
        PcStatus::Ok
    );
    assert_eq!(unsafe { tls::pc_tls_cfg_validate(scfg2) }, PcStatus::Ok);

    // A TLS (stream) server is never subject to the check.
    let (chain_pem, key_pem) = loopback_identity();
    let tcfg = tls::pc_tls_cfg_new(1, 0x0304);
    unsafe {
        assert_eq!(
            tls::pc_tls_cfg_set_certificate(
                tcfg,
                chain_pem.as_ptr(),
                chain_pem.len(),
                key_pem.as_ptr(),
                key_pem.len()
            ),
            PcStatus::Ok
        );
        assert_eq!(tls::pc_tls_cfg_validate(tcfg), PcStatus::Ok);
    }

    assert_eq!(
        unsafe { tls::pc_tls_cfg_validate(core::ptr::null()) },
        PcStatus::NullPointer
    );
    unsafe {
        tls::pc_tls_cfg_free(scfg);
        tls::pc_tls_cfg_free(scfg2);
        tls::pc_tls_cfg_free(tcfg);
    }
}

/// Drives a DTLS loopback handshake with the cookie exchange ON (secret +
/// peer address set through the new FFI), then exchanges application data
/// both ways. `addr` is the raw 4- or 16-byte peer address handed to
/// `pc_dtls_cfg_set_peer_addr`.
fn dtls_cookie_loopback(version: i32, addr: &[u8]) {
    let scfg = dtls_server_cfg(version);
    let secret = [0x37u8; 32];
    unsafe {
        assert_eq!(
            tls::pc_dtls_cfg_set_cookie_secret(scfg, secret.as_ptr(), secret.len()),
            PcStatus::Ok
        );
        assert_eq!(
            tls::pc_dtls_cfg_set_peer_addr(scfg, addr.as_ptr(), addr.len(), 5684),
            PcStatus::Ok
        );
        assert_eq!(tls::pc_tls_cfg_validate(scfg), PcStatus::Ok);
    }
    let server = unsafe { tls::pc_tls_new(scfg) };
    unsafe { tls::pc_tls_cfg_free(scfg) };
    assert!(!server.is_null());

    let (chain_pem, _) = loopback_identity();
    let ccfg = tls::pc_tls_cfg_new(0 /* client */, version);
    assert!(!ccfg.is_null());
    unsafe {
        assert_eq!(
            tls::pc_tls_cfg_add_root_pem(ccfg, chain_pem.as_ptr(), chain_pem.len()),
            PcStatus::Ok
        );
        let sni = b"loopback.example\0";
        assert_eq!(
            tls::pc_tls_cfg_set_server_name(ccfg, sni.as_ptr() as *const core::ffi::c_char),
            PcStatus::Ok
        );
    }
    let client = unsafe { tls::pc_tls_new(ccfg) };
    unsafe { tls::pc_tls_cfg_free(ccfg) };
    assert!(!client.is_null());

    // With cookies on, the first server flight is a HelloVerifyRequest /
    // HelloRetryRequest and the client re-sends its ClientHello — one more
    // round trip than the no-cookie smoke test.
    for _ in 0..40 {
        unsafe {
            let _ = tls::pc_tls_handshake(client);
            pump_wire(client, server);
            let _ = tls::pc_tls_handshake(server);
            pump_wire(server, client);
        }
        if unsafe { tls::pc_tls_is_handshake_complete(client) } == 1
            && unsafe { tls::pc_tls_is_handshake_complete(server) } == 1
        {
            break;
        }
    }
    assert_eq!(unsafe { tls::pc_tls_is_handshake_complete(client) }, 1);
    assert_eq!(unsafe { tls::pc_tls_is_handshake_complete(server) }, 1);
    let mut ver = 0u16;
    assert_eq!(
        unsafe { tls::pc_tls_negotiated_version(client, &mut ver) },
        PcStatus::Ok
    );
    assert_eq!(i32::from(ver), version);

    let ping = b"ping over cookie-protected dtls";
    assert_eq!(
        unsafe { tls::pc_tls_send(client, ping.as_ptr(), ping.len()) },
        PcStatus::Ok
    );
    unsafe { pump_wire(client, server) };
    let got = read_out(|p, l| unsafe { tls::pc_tls_recv(server, p, l) });
    assert_eq!(got, ping);

    let pong = b"pong";
    assert_eq!(
        unsafe { tls::pc_tls_send(server, pong.as_ptr(), pong.len()) },
        PcStatus::Ok
    );
    unsafe { pump_wire(server, client) };
    let got = read_out(|p, l| unsafe { tls::pc_tls_recv(client, p, l) });
    assert_eq!(got, pong);
    unsafe {
        tls::pc_tls_free(client);
        tls::pc_tls_free(server);
    }
}

/// FC-1: DTLS 1.2 with the HelloVerifyRequest cookie bound to an IPv4 peer.
#[test]
fn dtls12_cookie_loopback_completes_with_peer_addr() {
    dtls_cookie_loopback(0xFEFD_u32 as i32, &[127, 0, 0, 1]);
}

/// FC-1: DTLS 1.3 with the HelloRetryRequest cookie bound to an IPv6 peer.
#[test]
fn dtls13_cookie_loopback_completes_with_peer_addr() {
    let v6 = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    dtls_cookie_loopback(0xFEFC_u32 as i32, &v6);
}

/// [`tls13_loopback_pair_with_sni`] with the name [`loopback_identity`] holds.
fn tls13_loopback_pair() -> (*mut tls::PcTls, *mut tls::PcTls) {
    tls13_loopback_pair_with_sni(c"loopback.example")
}

/// Builds a handshaken TLS 1.3 loopback pair `(client, server)`; the client
/// sends `sni` and skips certificate verification. Caller frees both.
fn tls13_loopback_pair_with_sni(sni: &core::ffi::CStr) -> (*mut tls::PcTls, *mut tls::PcTls) {
    let (chain_pem, key_pem) = loopback_identity();
    let scfg = tls::pc_tls_cfg_new(1, 0x0304);
    assert!(!scfg.is_null());
    unsafe {
        assert_eq!(
            tls::pc_tls_cfg_set_certificate(
                scfg,
                chain_pem.as_ptr(),
                chain_pem.len(),
                key_pem.as_ptr(),
                key_pem.len()
            ),
            PcStatus::Ok
        );
    }
    let server = unsafe { tls::pc_tls_new(scfg) };
    unsafe { tls::pc_tls_cfg_free(scfg) };
    assert!(!server.is_null());

    let ccfg = tls::pc_tls_cfg_new(0, 0x0304);
    assert!(!ccfg.is_null());
    unsafe {
        assert_eq!(
            tls::pc_tls_cfg_set_verify_certificates(ccfg, 0),
            PcStatus::Ok
        );
        assert_eq!(
            tls::pc_tls_cfg_set_server_name(ccfg, sni.as_ptr()),
            PcStatus::Ok
        );
    }
    let client = unsafe { tls::pc_tls_new(ccfg) };
    unsafe { tls::pc_tls_cfg_free(ccfg) };
    assert!(!client.is_null());

    for _ in 0..20 {
        unsafe {
            let _ = tls::pc_tls_handshake(client);
            pump_wire(client, server);
            let _ = tls::pc_tls_handshake(server);
            pump_wire(server, client);
        }
        if unsafe { tls::pc_tls_is_handshake_complete(client) } == 1
            && unsafe { tls::pc_tls_is_handshake_complete(server) } == 1
        {
            break;
        }
    }
    assert_eq!(unsafe { tls::pc_tls_is_handshake_complete(client) }, 1);
    assert_eq!(unsafe { tls::pc_tls_is_handshake_complete(server) }, 1);
    (client, server)
}

/// The SNI is whatever an unauthenticated client sent. It used to reach the C
/// caller raw; now only something shaped like a host name does.
#[test]
fn tls_peer_server_name_is_a_host_name_or_an_error() {
    for (sni, want) in [
        (c"loopback.example", Some("loopback.example")),
        (c"_srv.A-1.example.", Some("_srv.A-1.example.")),
        (c"../../etc/passwd", None),
        (c"..", None),
        (c"a.example\r\nX-Injected: 1", None),
        (c"b\xc3\xbccher.example", None),
    ] {
        let (client, server) = tls13_loopback_pair_with_sni(sni);
        let mut out = [0u8; 64];
        let mut len = out.len();
        let st = unsafe { tls::pc_tls_peer_server_name(server, out.as_mut_ptr(), &mut len) };
        match want {
            Some(name) => {
                assert_eq!(st, PcStatus::Ok, "{sni:?}");
                assert_eq!(&out[..len], name.as_bytes());
            }
            None => {
                assert_eq!((st, len), (PcStatus::BadEncoding, 0), "{sni:?}");
                assert_eq!(out, [0u8; 64], "{sni:?} reached the caller");
            }
        }
        // A client has no peer name to report.
        len = out.len();
        let st = unsafe { tls::pc_tls_peer_server_name(client, out.as_mut_ptr(), &mut len) };
        assert_eq!((st, len), (PcStatus::Ok, 0));
        unsafe {
            tls::pc_tls_free(client);
            tls::pc_tls_free(server);
        }
    }

    // What a C string cannot carry through the client setter.
    for bad in [
        "",
        ".",
        "a.internal\0.public.example",
        "a b",
        "::1",
        ".a",
        "a..",
    ] {
        assert!(!tls::is_host_name(bad), "{bad:?}");
    }
    let longest = "a.".repeat(126) + "a";
    assert!(tls::is_host_name(&longest) && tls::is_host_name(&(longest.clone() + ".")));
    assert!(!tls::is_host_name(&(longest + "a")));
}

/// `pc_tls_cfg_set_groups` restricts the offer and the accept-set, and the
/// group the handshake used is readable by codepoint and by name — through
/// the default (X25519MLKEM768, the first share), a client pinned to
/// SecP256r1MLKEM768 (RFC 10024), and a server pinned to secp521r1, which
/// the default client reaches through a HelloRetryRequest.
#[test]
fn tls_cfg_set_groups_restricts_and_negotiated_group_reports() {
    fn pair(client_groups: &[u16], server_groups: &[u16]) -> (*mut tls::PcTls, *mut tls::PcTls) {
        let (chain_pem, key_pem) = loopback_identity();
        let scfg = tls::pc_tls_cfg_new(1, 0x0304);
        unsafe {
            assert_eq!(
                tls::pc_tls_cfg_set_certificate(
                    scfg,
                    chain_pem.as_ptr(),
                    chain_pem.len(),
                    key_pem.as_ptr(),
                    key_pem.len()
                ),
                PcStatus::Ok
            );
            assert_eq!(
                tls::pc_tls_cfg_set_groups(scfg, server_groups.as_ptr(), server_groups.len()),
                PcStatus::Ok
            );
        }
        let server = unsafe { tls::pc_tls_new(scfg) };
        unsafe { tls::pc_tls_cfg_free(scfg) };
        let ccfg = tls::pc_tls_cfg_new(0, 0x0304);
        unsafe {
            assert_eq!(
                tls::pc_tls_cfg_set_verify_certificates(ccfg, 0),
                PcStatus::Ok
            );
            let sni = b"loopback.example\0";
            assert_eq!(
                tls::pc_tls_cfg_set_server_name(ccfg, sni.as_ptr() as *const core::ffi::c_char),
                PcStatus::Ok
            );
            assert_eq!(
                tls::pc_tls_cfg_set_groups(ccfg, client_groups.as_ptr(), client_groups.len()),
                PcStatus::Ok
            );
        }
        let client = unsafe { tls::pc_tls_new(ccfg) };
        unsafe { tls::pc_tls_cfg_free(ccfg) };
        assert!(!client.is_null() && !server.is_null());
        for _ in 0..20 {
            unsafe {
                let _ = tls::pc_tls_handshake(client);
                pump_wire(client, server);
                let _ = tls::pc_tls_handshake(server);
                pump_wire(server, client);
            }
            if unsafe { tls::pc_tls_is_handshake_complete(client) } == 1
                && unsafe { tls::pc_tls_is_handshake_complete(server) } == 1
            {
                break;
            }
        }
        assert_eq!(unsafe { tls::pc_tls_is_handshake_complete(client) }, 1);
        assert_eq!(unsafe { tls::pc_tls_is_handshake_complete(server) }, 1);
        (client, server)
    }
    fn group_of(t: *mut tls::PcTls) -> (u16, alloc::vec::Vec<u8>) {
        let mut cp = 0u16;
        assert_eq!(
            unsafe { tls::pc_tls_negotiated_group(t, &mut cp) },
            PcStatus::Ok
        );
        let name = read_out(|p, l| unsafe { tls::pc_tls_negotiated_group_name(t, p, l) });
        (cp, name)
    }

    for (client_groups, server_groups, want, name) in [
        (&[][..], &[][..], 0x11ecu16, &b"X25519MLKEM768"[..]),
        (&[0x11eb][..], &[][..], 0x11eb, &b"SecP256r1MLKEM768"[..]),
        // The server selects in its own order, not the client's.
        (&[0x0018, 0x001d][..], &[][..], 0x001d, &b"x25519"[..]),
        (&[][..], &[0x0019][..], 0x0019, &b"secp521r1"[..]),
        (
            &[0x11ed][..],
            &[0x11ed, 0x001d][..],
            0x11ed,
            &b"SecP384r1MLKEM1024"[..],
        ),
    ] {
        let (client, server) = pair(client_groups, server_groups);
        assert_eq!(group_of(client), (want, name.to_vec()));
        assert_eq!(group_of(server), (want, name.to_vec()));
        unsafe {
            tls::pc_tls_free(client);
            tls::pc_tls_free(server);
        }
    }

    // Before the handshake: 0 and an empty name. Unknown codepoints and
    // null pointers are refused.
    let cfg = tls::pc_tls_cfg_new(0, 0x0304);
    let x448 = [0x001eu16];
    unsafe {
        assert_eq!(
            tls::pc_tls_cfg_set_groups(cfg, x448.as_ptr(), 1),
            PcStatus::Unsupported
        );
        assert_eq!(
            tls::pc_tls_cfg_set_groups(cfg, core::ptr::null(), 1),
            PcStatus::NullPointer
        );
        assert_eq!(
            tls::pc_tls_cfg_set_groups(core::ptr::null_mut(), x448.as_ptr(), 1),
            PcStatus::NullPointer
        );
        assert_eq!(
            tls::pc_tls_cfg_set_verify_certificates(cfg, 0),
            PcStatus::Ok
        );
    }
    let client = unsafe { tls::pc_tls_new(cfg) };
    unsafe { tls::pc_tls_cfg_free(cfg) };
    assert_eq!(group_of(client), (0, alloc::vec::Vec::new()));
    let mut cp = 1u16;
    assert_eq!(
        unsafe { tls::pc_tls_negotiated_group(core::ptr::null(), &mut cp) },
        PcStatus::NullPointer
    );
    unsafe { tls::pc_tls_free(client) };
}

/// FC-2: the peer's close_notify is observable — `pc_tls_recv` returns
/// `Closed` once the plaintext that preceded it has been drained, and
/// `pc_tls_received_close_notify` flips to 1. Before the alert both report
/// "still open", so a C caller can now tell a clean TLS EOF from a
/// truncated stream.
#[test]
fn tls_recv_reports_closed_after_peer_close_notify() {
    let (client, server) = tls13_loopback_pair();

    // Open connection: nothing pending is a plain Ok / 0, not Closed.
    assert_eq!(unsafe { tls::pc_tls_received_close_notify(client) }, 0);
    let mut len = 0usize;
    assert_eq!(
        unsafe { tls::pc_tls_recv(client, core::ptr::null_mut(), &mut len) },
        PcStatus::Ok
    );
    assert_eq!(len, 0);

    // Server: last words, then close_notify, in one wire flight.
    let bye = b"goodbye";
    assert_eq!(
        unsafe { tls::pc_tls_send(server, bye.as_ptr(), bye.len()) },
        PcStatus::Ok
    );
    assert_eq!(unsafe { tls::pc_tls_close(server) }, PcStatus::Ok);
    unsafe { pump_wire(server, client) };

    // Plaintext queued before the alert is delivered first...
    assert_eq!(unsafe { tls::pc_tls_received_close_notify(client) }, 1);
    let got = read_out(|p, l| unsafe { tls::pc_tls_recv(client, p, l) });
    assert_eq!(got, bye);
    // ...then the TLS-level EOF, repeatably.
    for _ in 0..2 {
        let mut len = 7usize;
        let mut buf = [0u8; 7];
        assert_eq!(
            unsafe { tls::pc_tls_recv(client, buf.as_mut_ptr(), &mut len) },
            PcStatus::Closed
        );
        assert_eq!(len, 0);
    }
    // Writing into a half-closed connection is refused by name.
    assert_eq!(
        unsafe { tls::pc_tls_send(client, bye.as_ptr(), bye.len()) },
        PcStatus::Closed
    );
    // The closing side has not received anything: still 0.
    assert_eq!(unsafe { tls::pc_tls_received_close_notify(server) }, 0);
    assert_eq!(
        unsafe { tls::pc_tls_received_close_notify(core::ptr::null()) },
        -1
    );
    unsafe {
        tls::pc_tls_free(client);
        tls::pc_tls_free(server);
    }
}

/// FC-2: a fatal alert from the peer surfaces as `TlsAlert`, not a generic
/// `Internal`. A plaintext `handshake_failure` in reply to the ClientHello
/// is the simplest such record.
#[test]
fn tls_feed_reports_fatal_alert_by_name() {
    let ccfg = tls::pc_tls_cfg_new(0, 0x0304);
    assert!(!ccfg.is_null());
    unsafe {
        assert_eq!(
            tls::pc_tls_cfg_set_verify_certificates(ccfg, 0),
            PcStatus::Ok
        );
        let sni = b"loopback.example\0";
        assert_eq!(
            tls::pc_tls_cfg_set_server_name(ccfg, sni.as_ptr() as *const core::ffi::c_char),
            PcStatus::Ok
        );
    }
    let client = unsafe { tls::pc_tls_new(ccfg) };
    unsafe { tls::pc_tls_cfg_free(ccfg) };
    assert!(!client.is_null());
    assert_eq!(
        unsafe { tls::pc_tls_handshake(client) },
        PcStatus::WantWrite
    );
    let ch = read_out(|p, l| unsafe { tls::pc_tls_pop(client, p, l) });
    assert!(!ch.is_empty());

    // Alert record: level fatal (2), description handshake_failure (40).
    let alert = [0x15u8, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    let mut consumed = 0usize;
    let st = unsafe { tls::pc_tls_feed(client, alert.as_ptr(), alert.len(), &mut consumed) };
    assert_eq!(st, PcStatus::TlsAlert);
    assert_eq!(consumed, alert.len());
    unsafe { tls::pc_tls_free(client) };
}

/// FC-7: `Version::from_i32` must not truncate with `as u16` — 0x1_0304 is
/// not TLS 1.3, and a negative value is not a wire version either.
#[test]
fn tls_cfg_new_rejects_versions_outside_u16() {
    for bad in [0x1_0304_i32, -1, i32::MIN, i32::MAX, 0x0305] {
        let cfg = tls::pc_tls_cfg_new(0, bad);
        assert!(cfg.is_null(), "version {bad:#x} must be rejected");
    }
    let cfg = tls::pc_tls_cfg_new(0, 0x0304);
    assert!(!cfg.is_null());
    unsafe { tls::pc_tls_cfg_free(cfg) };
}

/// FC-6: `pc_ec_self_signed_pem` must refuse a `days` whose notAfter cannot
/// be encoded (year > 9999) instead of wrapping the year and emitting a
/// certificate that expired centuries ago.
#[test]
fn ec_self_signed_pem_rejects_unencodable_days() {
    let key = ec::pc_ec_generate(1 /* P-256 */);
    assert!(!key.is_null());
    let cn = b"days.example\0";
    let cn_ptr = cn.as_ptr() as *const core::ffi::c_char;

    let mut len = 0usize;
    let st = unsafe {
        x509::pc_ec_self_signed_pem(key, cn_ptr, u32::MAX, core::ptr::null_mut(), &mut len)
    };
    assert_eq!(st, PcStatus::Unsupported);

    // The last encodable instant is 9999-12-31; ~3 million days from 2026
    // overshoots it, 30 days does not.
    let st = unsafe {
        x509::pc_ec_self_signed_pem(key, cn_ptr, 3_000_000, core::ptr::null_mut(), &mut len)
    };
    assert_eq!(st, PcStatus::Unsupported);
    let pem = read_out(|p, l| unsafe { x509::pc_ec_self_signed_pem(key, cn_ptr, 30, p, l) });
    assert!(pem.starts_with(b"-----BEGIN CERTIFICATE-----"));
    unsafe { ec::pc_ec_free(key) };
}

/// `pc_tls_cfg_set_renegotiation` + `pc_tls_renegotiate`: a TLS 1.2 pair
/// renegotiates from either side, and a limit of 0 with the `Notify` action
/// lets the client-initiated one through while raising the flag. Without
/// the opt-in `pc_tls_renegotiate` is refused.
#[test]
fn tls12_renegotiation_through_the_c_api() {
    fn pair(enable: bool, limit: i32, action: i32) -> (*mut tls::PcTls, *mut tls::PcTls) {
        let (chain_pem, key_pem) = loopback_identity();
        let scfg = tls::pc_tls_cfg_new(1, 0x0303);
        let ccfg = tls::pc_tls_cfg_new(0, 0x0303);
        let sni = b"loopback.example\0";
        unsafe {
            assert_eq!(
                tls::pc_tls_cfg_set_certificate(
                    scfg,
                    chain_pem.as_ptr(),
                    chain_pem.len(),
                    key_pem.as_ptr(),
                    key_pem.len()
                ),
                PcStatus::Ok
            );
            if enable {
                assert_eq!(
                    tls::pc_tls_cfg_set_renegotiation(scfg, 1, limit, 300, action),
                    PcStatus::Ok
                );
                assert_eq!(
                    tls::pc_tls_cfg_set_renegotiation(ccfg, 1, -1, 0, 0),
                    PcStatus::Ok
                );
            }
            assert_eq!(
                tls::pc_tls_cfg_set_renegotiation(ccfg, 1, -1, 0, 7),
                PcStatus::Unsupported
            );
            assert_eq!(
                tls::pc_tls_cfg_set_verify_certificates(ccfg, 0),
                PcStatus::Ok
            );
            assert_eq!(
                tls::pc_tls_cfg_set_server_name(ccfg, sni.as_ptr() as *const core::ffi::c_char),
                PcStatus::Ok
            );
        }
        let server = unsafe { tls::pc_tls_new(scfg) };
        let client = unsafe { tls::pc_tls_new(ccfg) };
        unsafe {
            tls::pc_tls_cfg_free(scfg);
            tls::pc_tls_cfg_free(ccfg);
        }
        for _ in 0..20 {
            unsafe {
                let _ = tls::pc_tls_handshake(client);
                pump_wire(client, server);
                let _ = tls::pc_tls_handshake(server);
                pump_wire(server, client);
            }
        }
        assert_eq!(unsafe { tls::pc_tls_is_handshake_complete(client) }, 1);
        assert_eq!(unsafe { tls::pc_tls_is_handshake_complete(server) }, 1);
        (client, server)
    }
    unsafe fn settle(client: *mut tls::PcTls, server: *mut tls::PcTls) {
        for _ in 0..8 {
            unsafe {
                pump_wire(client, server);
                pump_wire(server, client);
            }
        }
    }

    let (client, server) = pair(false, 2, 0);
    assert_eq!(
        unsafe { tls::pc_tls_renegotiate(client) },
        PcStatus::Unsupported
    );
    assert_eq!(
        unsafe { tls::pc_tls_renegotiate(server) },
        PcStatus::Unsupported
    );
    unsafe {
        tls::pc_tls_free(client);
        tls::pc_tls_free(server);
    }

    let (client, server) = pair(true, 0, 2);
    assert_eq!(unsafe { tls::pc_tls_renegotiate(server) }, PcStatus::Ok);
    unsafe { settle(client, server) };
    assert_eq!(unsafe { tls::pc_tls_renegotiation_count(client) }, 1);
    assert_eq!(
        unsafe { tls::pc_tls_renegotiation_limit_exceeded(server) },
        0
    );
    assert_eq!(unsafe { tls::pc_tls_renegotiate(client) }, PcStatus::Ok);
    let msg = b"after renegotiation";
    assert_eq!(
        unsafe { tls::pc_tls_send(client, msg.as_ptr(), msg.len()) },
        PcStatus::Ok
    );
    unsafe { settle(client, server) };
    assert_eq!(unsafe { tls::pc_tls_renegotiation_count(server) }, 2);
    assert_eq!(
        unsafe { tls::pc_tls_renegotiation_limit_exceeded(server) },
        1
    );
    let mut buf = [0u8; 64];
    let mut len = buf.len();
    assert_eq!(
        unsafe { tls::pc_tls_recv(server, buf.as_mut_ptr(), &mut len) },
        PcStatus::Ok
    );
    assert_eq!(&buf[..len], msg);
    assert_eq!(
        unsafe { tls::pc_tls_renegotiation_count(core::ptr::null()) },
        -1
    );
    unsafe {
        tls::pc_tls_free(client);
        tls::pc_tls_free(server);
    }
}

// ---- Closed connections report `Closed` on the send paths -----------------

/// `pc_tls_abort` queues the chosen fatal alert; once it is popped and fed
/// to the peer, the peer fails with `TlsAlert`. The aborting handle is
/// closed for sending.
#[test]
fn tls_abort_delivers_the_chosen_alert() {
    let (client, server) = tls13_loopback_pair();
    assert_eq!(unsafe { tls::pc_tls_abort(client, 48) }, PcStatus::Ok);
    assert_eq!(unsafe { tls::pc_tls_abort(client, 42) }, PcStatus::Ok);
    let msg = b"after abort";
    assert_eq!(
        unsafe { tls::pc_tls_send(client, msg.as_ptr(), msg.len()) },
        PcStatus::Closed
    );
    let mut len = 0usize;
    assert_eq!(
        unsafe { tls::pc_tls_pop(client, core::ptr::null_mut(), &mut len) },
        PcStatus::BufferTooSmall
    );
    let mut buf = vec![0u8; len];
    assert_eq!(
        unsafe { tls::pc_tls_pop(client, buf.as_mut_ptr(), &mut len) },
        PcStatus::Ok
    );
    let mut consumed = 0usize;
    assert_eq!(
        unsafe { tls::pc_tls_feed(server, buf.as_ptr(), len, &mut consumed) },
        PcStatus::TlsAlert
    );
    assert_eq!(
        unsafe { tls::pc_tls_abort(core::ptr::null_mut(), 48) },
        PcStatus::NullPointer
    );
    unsafe {
        tls::pc_tls_free(client);
        tls::pc_tls_free(server);
    }
}

/// A local `pc_tls_close` must make every later `pc_tls_send` on that handle
/// come back as `Closed` by name — not `Ok` for a record the peer is bound
/// to ignore, and not an unexplained `Internal`. The peer's view of the
/// close is unchanged: its `pc_tls_recv` reports the TLS-level EOF.
#[test]
fn tls_send_after_local_close_reports_closed() {
    let (client, server) = tls13_loopback_pair();
    let msg = b"after close";

    assert_eq!(unsafe { tls::pc_tls_close(server) }, PcStatus::Ok);
    for _ in 0..2 {
        assert_eq!(
            unsafe { tls::pc_tls_send(server, msg.as_ptr(), msg.len()) },
            PcStatus::Closed
        );
    }
    // Idempotent, and still `Closed` afterwards.
    assert_eq!(unsafe { tls::pc_tls_close(server) }, PcStatus::Ok);
    assert_eq!(
        unsafe { tls::pc_tls_send(server, msg.as_ptr(), msg.len()) },
        PcStatus::Closed
    );
    // The close_notify itself is still delivered to the peer.
    unsafe { pump_wire(server, client) };
    assert_eq!(unsafe { tls::pc_tls_received_close_notify(client) }, 1);
    let mut len = 0usize;
    assert_eq!(
        unsafe { tls::pc_tls_recv(client, core::ptr::null_mut(), &mut len) },
        PcStatus::Closed
    );
    assert_eq!(len, 0);
    unsafe {
        tls::pc_tls_free(client);
        tls::pc_tls_free(server);
    }
}

/// Moves every pending datagram from `from` to `to`, returning how many
/// bytes moved (0 when nothing was pending).
unsafe fn pump_quic(from: *mut quic::PcQuic, to: *mut quic::PcQuic) -> usize {
    let mut total = 0usize;
    for _ in 0..64 {
        let dg = read_out(|p, l| unsafe { quic::pc_quic_pop_datagram(from, p, l) });
        if dg.is_empty() {
            break;
        }
        total += dg.len();
        assert_eq!(
            unsafe { quic::pc_quic_feed_datagram(to, dg.as_ptr(), dg.len()) },
            PcStatus::Ok
        );
    }
    total
}

/// Builds a QUIC `(client, server)` pair from the given server identity,
/// without a peer address on either side; the client trusts the leaf as a
/// root. Caller frees both.
fn quic_unconnected_pair(
    chain_pem: &str,
    key_pem: &str,
    require_retry: bool,
) -> (*mut quic::PcQuic, *mut quic::PcQuic) {
    let scfg = quic::pc_quic_cfg_new(1 /* server */);
    assert!(!scfg.is_null());
    unsafe {
        assert_eq!(
            quic::pc_quic_cfg_set_certificate(
                scfg,
                chain_pem.as_ptr(),
                chain_pem.len(),
                key_pem.as_ptr(),
                key_pem.len()
            ),
            PcStatus::Ok
        );
        assert_eq!(
            quic::pc_quic_cfg_set_require_retry(scfg, i32::from(require_retry)),
            PcStatus::Ok
        );
    }
    set_test_alpn(scfg);
    let server = unsafe { quic::pc_quic_new(scfg) };
    unsafe { quic::pc_quic_cfg_free(scfg) };
    assert!(!server.is_null());

    let ccfg = quic::pc_quic_cfg_new(0 /* client */);
    assert!(!ccfg.is_null());
    unsafe {
        assert_eq!(
            quic::pc_quic_cfg_add_root_pem(ccfg, chain_pem.as_ptr(), chain_pem.len()),
            PcStatus::Ok
        );
        let sni = b"loopback.example\0";
        assert_eq!(
            quic::pc_quic_cfg_set_server_name(ccfg, sni.as_ptr() as *const core::ffi::c_char),
            PcStatus::Ok
        );
    }
    set_test_alpn(ccfg);
    let client = unsafe { quic::pc_quic_new(ccfg) };
    unsafe { quic::pc_quic_cfg_free(ccfg) };
    assert!(!client.is_null());
    (client, server)
}

/// Builds a handshaken QUIC loopback pair `(client, server)` from the given
/// server identity, driven exactly as `tests/ffi_quic_smoke.c` drives it:
/// the client trusts the leaf as a root, both sides pump datagrams until
/// `pc_quic_is_handshake_complete` reports 1 on each, ticking the PTO timer
/// whenever nothing moves. Caller frees both.
fn quic_loopback_pair_with(
    chain_pem: &str,
    key_pem: &str,
) -> (*mut quic::PcQuic, *mut quic::PcQuic) {
    let (client, server) = quic_unconnected_pair(chain_pem, key_pem, false);

    // ::ffff:127.0.0.1
    let v4mapped = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
    for q in [client, server] {
        assert_eq!(
            unsafe { quic::pc_quic_set_peer_addr(q, v4mapped.as_ptr(), 16, 4433) },
            PcStatus::Ok
        );
    }

    let done = |q: *const quic::PcQuic| {
        let mut v = 0i32;
        assert_eq!(
            unsafe { quic::pc_quic_is_handshake_complete(q, &mut v) },
            PcStatus::Ok
        );
        v == 1
    };
    for _ in 0..32 {
        if done(client) && done(server) {
            break;
        }
        let c_to_s = unsafe { pump_quic(client, server) };
        let s_to_c = unsafe { pump_quic(server, client) };
        if c_to_s == 0 && s_to_c == 0 {
            for q in [client, server] {
                let (mut s, mut ns, mut has) = (0u64, 0u32, 0i32);
                assert_eq!(
                    unsafe { quic::pc_quic_next_timeout(q, &mut s, &mut ns, &mut has) },
                    PcStatus::Ok
                );
                assert_eq!(
                    unsafe { quic::pc_quic_on_timeout(q, s + 1, ns) },
                    PcStatus::Ok
                );
            }
        }
    }
    assert!(done(client), "client handshake did not complete");
    assert!(done(server), "server handshake did not complete");
    // Drain the post-handshake control flights (NEW_CID / HANDSHAKE_DONE).
    for _ in 0..8 {
        let a = unsafe { pump_quic(client, server) };
        let b = unsafe { pump_quic(server, client) };
        if a == 0 && b == 0 {
            break;
        }
    }
    (client, server)
}

/// [`quic_loopback_pair_with`] under the P-256 [`loopback_identity`].
fn quic_loopback_pair() -> (*mut quic::PcQuic, *mut quic::PcQuic) {
    let (chain_pem, key_pem) = loopback_identity();
    quic_loopback_pair_with(&chain_pem, &key_pem)
}

/// A Retry token is bound to the client's address. A server that requires
/// Retry but was never told the address used to take the Initial without one,
/// with every call returning `PC_OK`; it now refuses the datagram by name.
#[test]
fn quic_require_retry_needs_the_peer_address() {
    let (chain_pem, key_pem) = loopback_identity();
    let (client, server) = quic_unconnected_pair(&chain_pem, &key_pem, true);
    let initial = read_out(|p, l| unsafe { quic::pc_quic_pop_datagram(client, p, l) });
    assert!(!initial.is_empty());
    let feed = || unsafe { quic::pc_quic_feed_datagram(server, initial.as_ptr(), initial.len()) };
    let pop = || read_out(|p, l| unsafe { quic::pc_quic_pop_datagram(server, p, l) });

    assert_eq!(feed(), PcStatus::BadConfig);
    assert!(pop().is_empty(), "the Initial was processed without Retry");

    // ::ffff:192.0.2.1
    let addr = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1];
    assert_eq!(
        unsafe { quic::pc_quic_set_peer_addr(server, addr.as_ptr(), 16, 4433) },
        PcStatus::Ok
    );
    assert_eq!(feed(), PcStatus::Ok);
    let reply = pop();
    // RFC 9000 §17.2.5: long header, fixed bit, packet type 3 (Retry).
    assert_eq!(reply[0] & 0xf0, 0xf0, "expected a Retry packet");
    assert!(pop().is_empty(), "nothing but the Retry may be sent");

    unsafe {
        quic::pc_quic_free(client);
        quic::pc_quic_free(server);
    }
}

/// After a local `pc_quic_close` every send-side entry point reports
/// `Closed` by name (with its out-parameter zeroed) rather than `Internal`
/// or a silently discarded write, and the peer — once it has drained the
/// CONNECTION_CLOSE — reports the same for its own send paths.
#[test]
fn quic_send_paths_after_local_close_report_closed() {
    let (client, server) = quic_loopback_pair();
    let payload = b"ping";

    // Live: a stream opens and takes data.
    let mut sid = u64::MAX;
    assert_eq!(
        unsafe { quic::pc_quic_open_bidi(client, &mut sid) },
        PcStatus::Ok
    );
    let mut written = 0usize;
    assert_eq!(
        unsafe {
            quic::pc_quic_stream_write(client, sid, payload.as_ptr(), payload.len(), &mut written)
        },
        PcStatus::Ok
    );
    assert_eq!(written, payload.len());

    assert_eq!(
        unsafe { quic::pc_quic_close(client, 0x42, core::ptr::null(), 0) },
        PcStatus::Ok
    );

    let mut id = u64::MAX;
    assert_eq!(
        unsafe { quic::pc_quic_open_bidi(client, &mut id) },
        PcStatus::Closed
    );
    assert_eq!(id, 0, "id_out is zeroed on error");
    id = u64::MAX;
    assert_eq!(
        unsafe { quic::pc_quic_open_uni(client, &mut id) },
        PcStatus::Closed
    );
    assert_eq!(id, 0);
    written = usize::MAX;
    assert_eq!(
        unsafe {
            quic::pc_quic_stream_write(client, sid, payload.as_ptr(), payload.len(), &mut written)
        },
        PcStatus::Closed
    );
    assert_eq!(written, 0, "written_out is zeroed on error");
    let mut cap = usize::MAX;
    assert_eq!(
        unsafe { quic::pc_quic_stream_send_capacity(client, sid, &mut cap) },
        PcStatus::Closed
    );
    assert_eq!(cap, 0);
    assert_eq!(
        unsafe { quic::pc_quic_stream_finish(client, sid) },
        PcStatus::Closed
    );
    assert_eq!(
        unsafe { quic::pc_quic_stream_reset(client, sid, 1) },
        PcStatus::Closed
    );
    assert_eq!(
        unsafe { quic::pc_quic_stream_stop_sending(client, sid, 1) },
        PcStatus::Closed
    );
    assert_eq!(
        unsafe { quic::pc_quic_send_datagram(client, payload.as_ptr(), payload.len()) },
        PcStatus::Closed
    );
    assert_eq!(
        unsafe { quic::pc_quic_initiate_key_update(client) },
        PcStatus::Closed
    );

    // The peer drains the CONNECTION_CLOSE and is now draining: same answer.
    assert!(unsafe { pump_quic(client, server) } > 0);
    let mut sid2 = 0u64;
    assert_eq!(
        unsafe { quic::pc_quic_open_bidi(server, &mut sid2) },
        PcStatus::Closed
    );
    assert_eq!(
        unsafe { quic::pc_quic_send_datagram(server, payload.as_ptr(), payload.len()) },
        PcStatus::Closed
    );

    unsafe {
        quic::pc_quic_free(client);
        quic::pc_quic_free(server);
    }
}

// ---- Out-parameters are defined on every return path ----------------------

/// `pc_quic_stream_read` used to return `Internal` for an unknown stream
/// without touching `*out_len` / `*fin_seen`, so a C caller that trusted the
/// documented "bytes copied" meaning read whatever was in the variables. Both
/// are now defined on every path (the size-capped `BufferTooSmall` included).
#[test]
fn quic_stream_read_defines_out_params_on_error() {
    use core::ffi::c_char;
    let cfg = quic::pc_quic_cfg_new(0);
    assert!(!cfg.is_null());
    let sni = b"loopback.example\0";
    assert_eq!(
        unsafe { quic::pc_quic_cfg_set_server_name(cfg, sni.as_ptr() as *const c_char) },
        PcStatus::Ok
    );
    let _ = unsafe { quic::pc_quic_cfg_set_verify_certificates(cfg, 0) };
    set_test_alpn(cfg);
    let q = unsafe { quic::pc_quic_new(cfg) };
    unsafe { quic::pc_quic_cfg_free(cfg) };
    assert!(!q.is_null());

    // Unknown stream (no handshake, no streams): Internal, both zeroed.
    let mut buf = [0u8; 16];
    let mut out_len = buf.len();
    let mut fin = 7i32;
    let st = unsafe { quic::pc_quic_stream_read(q, 4, buf.as_mut_ptr(), &mut out_len, &mut fin) };
    assert_eq!(st, PcStatus::Internal);
    assert_eq!(out_len, 0, "*out_len must be 0, not the capacity passed in");
    assert_eq!(fin, 0);

    // Capacity above the 1 MiB ceiling is clamped, not an error of its own:
    // the unknown stream still answers Internal with both zeroed.
    let mut big = vec![0u8; (1 << 20) + 16];
    let mut out_len = big.len();
    let mut fin = 7i32;
    let st = unsafe { quic::pc_quic_stream_read(q, 4, big.as_mut_ptr(), &mut out_len, &mut fin) };
    assert_eq!(st, PcStatus::Internal);
    assert_eq!(out_len, 0);
    assert_eq!(fin, 0);

    // Non-zero capacity with a NULL buffer: NullPointer, both zeroed.
    let mut out_len = 16usize;
    let mut fin = 7i32;
    let st =
        unsafe { quic::pc_quic_stream_read(q, 4, core::ptr::null_mut(), &mut out_len, &mut fin) };
    assert_eq!(st, PcStatus::NullPointer);
    assert_eq!(out_len, 0);
    assert_eq!(fin, 0);

    // The scalar out-parameters of the other query calls follow suit.
    let mut written = 9usize;
    let st = unsafe { quic::pc_quic_stream_write(q, 4, buf.as_ptr(), 4, &mut written) };
    assert_eq!(st, PcStatus::Internal);
    assert_eq!(written, 0);
    let mut cap = 9usize;
    assert_eq!(
        unsafe { quic::pc_quic_stream_send_capacity(q, 4, &mut cap) },
        PcStatus::Internal
    );
    assert_eq!(cap, 0);
    let (mut code, mut initiator, mut is_app, mut rlen) = (9u64, 9i32, 9i32, 9usize);
    let st = unsafe {
        quic::pc_quic_close_info(
            q,
            &mut code,
            &mut initiator,
            &mut is_app,
            core::ptr::null_mut(),
            &mut rlen,
        )
    };
    assert_eq!(st, PcStatus::WantRead);
    assert_eq!((code, initiator, is_app, rlen), (0, 0, 0, 0));
    // No peer certificate yet: BadEncoding, length zeroed.
    let mut len = 64usize;
    assert_eq!(
        unsafe { quic::pc_quic_peer_certificate(q, core::ptr::null_mut(), &mut len) },
        PcStatus::BadEncoding
    );
    assert_eq!(len, 0);

    unsafe { quic::pc_quic_free(q) };
}

/// The in/out length convention across the rest of the ABI: on any status
/// other than `Ok` / `BufferTooSmall`, `*out_len` is 0 rather than the
/// capacity the caller passed in.
#[test]
fn out_len_is_zeroed_on_error_paths() {
    // Unsupported algorithm id.
    let mut out = [0u8; 64];
    let mut len = out.len();
    let st = unsafe { hash::pc_digest(0x7fff_ffff, b"x".as_ptr(), 1, out.as_mut_ptr(), &mut len) };
    assert_eq!(st, PcStatus::Unsupported);
    assert_eq!(len, 0);

    // NULL handle.
    let mut len = out.len();
    let st = unsafe {
        ec::pc_ec_sign(
            core::ptr::null(),
            b"m".as_ptr(),
            1,
            out.as_mut_ptr(),
            &mut len,
        )
    };
    assert_eq!(st, PcStatus::NullPointer);
    assert_eq!(len, 0);

    // A TLS handle before any handshake: no peer certificate, no timeout.
    let ccfg = tls::pc_tls_cfg_new(0, 0x0304);
    assert!(!ccfg.is_null());
    let sni = b"loopback.example\0";
    assert_eq!(
        unsafe { tls::pc_tls_cfg_set_server_name(ccfg, sni.as_ptr() as *const core::ffi::c_char) },
        PcStatus::Ok
    );
    let client = unsafe { tls::pc_tls_new(ccfg) };
    unsafe { tls::pc_tls_cfg_free(ccfg) };
    assert!(!client.is_null());
    let mut len = out.len();
    assert_eq!(
        unsafe { tls::pc_tls_peer_certificate(client, out.as_mut_ptr(), &mut len) },
        PcStatus::BadEncoding
    );
    assert_eq!(len, 0);
    let (mut s, mut ns, mut has) = (9u64, 9u32, 9i32);
    assert_eq!(
        unsafe { tls::pc_dtls_next_timeout(client, &mut s, &mut ns, &mut has) },
        PcStatus::Unsupported
    );
    assert_eq!((s, ns, has), (0, 0, 0));
    unsafe { tls::pc_tls_free(client) };

    // `pc_ec_self_signed_pem` on every non-OK exit: NULL key, undecodable
    // CN, unencodable validity. It used to return the guarded status as-is,
    // leaving the caller's capacity in `*out_len`.
    let cn = b"zeroed.example\0";
    let cn_ptr = cn.as_ptr() as *const core::ffi::c_char;
    let mut len = out.len();
    let st = unsafe {
        x509::pc_ec_self_signed_pem(core::ptr::null(), cn_ptr, 30, out.as_mut_ptr(), &mut len)
    };
    assert_eq!(st, PcStatus::NullPointer);
    assert_eq!(len, 0);
    let key = ec::pc_ec_generate(1 /* P-256 */);
    assert!(!key.is_null());
    let bad_cn = b"\xff\0";
    let mut len = out.len();
    let st = unsafe {
        x509::pc_ec_self_signed_pem(
            key,
            bad_cn.as_ptr() as *const core::ffi::c_char,
            30,
            out.as_mut_ptr(),
            &mut len,
        )
    };
    assert_eq!(st, PcStatus::BadEncoding);
    assert_eq!(len, 0);
    let mut len = out.len();
    let st =
        unsafe { x509::pc_ec_self_signed_pem(key, cn_ptr, u32::MAX, out.as_mut_ptr(), &mut len) };
    assert_eq!(st, PcStatus::Unsupported);
    assert_eq!(len, 0);
    unsafe { ec::pc_ec_free(key) };
}

// ---- TLS and QUIC accept the same private-key forms -----------------------

/// A self-signed identity `(chain_pem, key_pem)` for each key algorithm the
/// two `*_cfg_set_certificate` entry points accept, keyed by the PEM form
/// the loader must recognise.
fn identities_for_every_key_form()
-> Vec<(&'static str, alloc::string::String, alloc::string::String)> {
    use crate::ec::{BoxedEcdsaPrivateKey, CurveId, Ed448PrivateKey, Ed25519PrivateKey};
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    let mut rng = crate::rng::HmacDrbg::<crate::hash::Sha256>::new(b"ffi-key-forms", b"nonce", &[]);
    let name = DistinguishedName::common_name("loopback.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2044, 1, 1, 0, 0, 0),
    );
    let cert = |signer: &CertSigner| {
        Certificate::self_signed_general(signer, &name, &validity, 1, false, &["loopback.example"])
            .unwrap()
            .to_pem()
    };
    let ec = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
    let ed25519 = Ed25519PrivateKey::generate(&mut rng);
    let ed448 = Ed448PrivateKey::generate(&mut rng);
    vec![
        ("EC SEC1", cert(&CertSigner::Ecdsa(&ec)), ec.to_sec1_pem()),
        (
            "EC PKCS#8",
            cert(&CertSigner::Ecdsa(&ec)),
            ec.to_pkcs8_pem(),
        ),
        (
            "Ed25519 PKCS#8",
            cert(&CertSigner::Ed25519(&ed25519)),
            ed25519.to_pkcs8_pem(),
        ),
        (
            "Ed448 PKCS#8",
            cert(&CertSigner::Ed448(&ed448)),
            ed448.to_pkcs8_pem(),
        ),
    ]
}

/// `pc_quic_cfg_set_certificate` used to have its own copy of the key
/// loader, one arm short: an Ed448 key was `BadEncoding` for QUIC while
/// TLS accepted it. Both entry points now share one loader, so every key
/// form is accepted by both — and an Ed448 identity carries a QUIC
/// handshake end to end.
#[test]
fn tls_and_quic_set_certificate_accept_the_same_key_forms() {
    for (form, chain_pem, key_pem) in identities_for_every_key_form() {
        let tcfg = tls::pc_tls_cfg_new(1, 0x0304);
        assert!(!tcfg.is_null());
        assert_eq!(
            unsafe {
                tls::pc_tls_cfg_set_certificate(
                    tcfg,
                    chain_pem.as_ptr(),
                    chain_pem.len(),
                    key_pem.as_ptr(),
                    key_pem.len(),
                )
            },
            PcStatus::Ok,
            "TLS rejects {form}"
        );
        unsafe { tls::pc_tls_cfg_free(tcfg) };

        let qcfg = quic::pc_quic_cfg_new(1);
        assert!(!qcfg.is_null());
        assert_eq!(
            unsafe {
                quic::pc_quic_cfg_set_certificate(
                    qcfg,
                    chain_pem.as_ptr(),
                    chain_pem.len(),
                    key_pem.as_ptr(),
                    key_pem.len(),
                )
            },
            PcStatus::Ok,
            "QUIC rejects {form}"
        );
        unsafe { quic::pc_quic_cfg_free(qcfg) };
    }

    // The Ed448 identity is usable, not merely accepted: a full QUIC
    // handshake completes under it, and the client sees that leaf.
    let (_, chain_pem, key_pem) = identities_for_every_key_form().pop().unwrap();
    let (client, server) = quic_loopback_pair_with(&chain_pem, &key_pem);
    let leaf = read_out(|p, l| unsafe { quic::pc_quic_peer_certificate(client, p, l) });
    assert_eq!(leaf, pem_decode(&chain_pem, "CERTIFICATE").unwrap());
    unsafe {
        quic::pc_quic_free(client);
        quic::pc_quic_free(server);
    }
}

#[test]
fn csr_builder_preserves_typed_names() {
    use super::csr::pc_csr_create_ed25519_pem;
    use crate::x509::{CertificationRequest, GeneralName};
    let key = ec::pc_ed25519_generate();
    assert!(!key.is_null());
    let cn = "test.example";
    let build = |names: &str, out, len| unsafe {
        pc_csr_create_ed25519_pem(
            key,
            cn.as_ptr().cast(),
            cn.len(),
            names.as_ptr().cast(),
            names.len(),
            out,
            len,
        )
    };
    let names =
        "test.example\r\nIP:192.0.2.1\n::1\nemail:ops@example.org\nURI:https://example.org/\n";
    let pem = read_out(|p, l| build(names, p, l));
    let req = CertificationRequest::from_pem(core::str::from_utf8(&pem).unwrap()).unwrap();
    req.verify_self_signed().unwrap();
    assert_eq!(
        req.subject_alt_general_names().unwrap(),
        vec![
            GeneralName::Dns(cn.into()),
            GeneralName::IpV4([192, 0, 2, 1]),
            GeneralName::IpV6(core::net::Ipv6Addr::LOCALHOST.octets()),
            GeneralName::Email("ops@example.org".into()),
            GeneralName::Uri("https://example.org/".into()),
        ]
    );
    for invalid in ["IP:example.org", "URI:", "one\0two", "host.example\nemail:"] {
        let mut scratch = [0xaa; 10];
        let mut n = scratch.len();
        assert_eq!(
            build(invalid, scratch.as_mut_ptr(), &mut n),
            PcStatus::BadEncoding
        );
        assert_eq!(n, 0);
        assert_eq!(scratch, [0xaa; 10]);
    }
    unsafe { ec::pc_ed25519_free(key) };
}

/// `pc_csr_analyze` reports what a request asks for: the names a reviewer
/// has to check are the SANs, which no CSR entry point used to expose, and
/// `pc_csr_subject_cn` answers `BadEncoding` both for "no CN" and for "the
/// subject does not decode".
#[test]
fn csr_analyze_reports_names_and_refuses_undecodable_requests() {
    use super::csr::{
        pc_csr_analyze, pc_csr_free, pc_csr_from_der, pc_csr_subject_cn, pc_csr_verify_self_signed,
    };
    use crate::der::{
        encode_bit_string, encode_context, encode_integer, encode_sequence, encode_string,
        encode_tlv, oid_tlv, tag,
    };
    use crate::ec::Ed25519PrivateKey;
    use crate::x509::{CertSigner, DistinguishedName, Extension, GeneralName, extension, oid};

    let mut rng = crate::rng::HmacDrbg::<crate::hash::Sha256>::new(b"ffi-csr", b"nonce", &[]);
    let key = Ed25519PrivateKey::generate(&mut rng);
    let signer = CertSigner::Ed25519(&key);
    let spki = signer.public_key().to_spki_der();
    // A correctly signed request around a hand-made Name and attribute list,
    // so that only the field under test is unusual.
    let request = |name: &[u8], attributes: &[u8]| {
        let info = [
            &encode_integer(&[0]),
            name,
            &spki,
            &encode_context(0, attributes),
        ];
        let info = encode_sequence(&info.concat());
        let signature = encode_bit_string(&signer.sign(&info).unwrap());
        encode_sequence(&[info, signer.algorithm_identifier(), signature].concat())
    };
    let name = |attributes: &[(&[u64], u8, &str)]| {
        let rdns: Vec<Vec<u8>> = attributes
            .iter()
            .map(|(id, string_tag, value)| {
                let value = encode_string(*string_tag, value);
                encode_tlv(tag::SET, &encode_sequence(&[oid_tlv(id), value].concat()))
            })
            .collect();
        encode_sequence(&rdns.concat())
    };
    let attribute = |id: &[u64], value: &[u8]| {
        encode_sequence(&[oid_tlv(id), encode_tlv(tag::SET, value)].concat())
    };
    let extensions = |list: &[Extension]| {
        let list: Vec<Vec<u8>> = list.iter().map(Extension::to_der).collect();
        attribute(oid::EXTENSION_REQUEST, &encode_sequence(&list.concat()))
    };
    // (signature status, CN status, analyze status, JSON)
    let inspect = |der: &[u8]| {
        let csr = unsafe { pc_csr_from_der(der.as_ptr(), der.len()) };
        assert!(!csr.is_null());
        let verified = unsafe { pc_csr_verify_self_signed(csr) };
        let mut buf = [0u8; 4096];
        let mut len = buf.len();
        let cn = unsafe { pc_csr_subject_cn(csr, buf.as_mut_ptr(), &mut len) };
        buf.fill(0xaa);
        len = buf.len();
        let st = unsafe { pc_csr_analyze(csr, buf.as_mut_ptr(), &mut len) };
        if st == PcStatus::Ok {
            let json = read_out(|p, l| unsafe { pc_csr_analyze(csr, p, l) });
            assert_eq!(json, buf[..len]);
        } else {
            // A refused request reports nothing, not even in part.
            assert_eq!(len, 0);
            assert!(buf.iter().all(|&b| b == 0xaa));
        }
        unsafe { pc_csr_free(csr) };
        let json = core::str::from_utf8(&buf[..len]).unwrap();
        (verified, cn, st, alloc::string::String::from(json))
    };

    // A harmless CN in front of the names the applicant is really after, a
    // request to become a CA, and attributes `DistinguishedName` drops: a
    // second CN and a localityName.
    let plain = DistinguishedName::common_name("intranet.example").to_der();
    let cn_then_cn = name(&[
        (&[2, 5, 4, 7], tag::UTF8_STRING, "Tokyo \"\\\" \u{e9}"),
        (oid::COMMON_NAME, tag::UTF8_STRING, "login.victim.example"),
        (oid::COMMON_NAME, tag::UTF8_STRING, "intranet.example"),
    ]);
    let sans = extension::subject_alt_name(&[
        GeneralName::Dns("*.victim.example".into()),
        GeneralName::IpV4([192, 0, 2, 1]),
        GeneralName::IpV6(core::net::Ipv6Addr::LOCALHOST.octets()),
        GeneralName::Email("ops@victim.example".into()),
        GeneralName::Uri("https://victim.example/\"".into()),
        GeneralName::DirectoryName(DistinguishedName::common_name("dir").with_country("FR")),
    ]);
    let attributes = [
        extensions(&[
            sans,
            extension::basic_constraints(true, Some(300)),
            Extension {
                oid: vec![1, 2, 3, 4],
                critical: false,
                value: vec![5, 0],
            },
        ]),
        attribute(
            &[1, 2, 840, 113549, 1, 9, 7],
            &encode_string(tag::UTF8_STRING, "hunter2"),
        ),
        // Microsoft's own extension request: other CAs honour it, so its
        // presence must show.
        attribute(&[1, 3, 6, 1, 4, 1, 311, 2, 1, 14], &encode_sequence(&[])),
    ];
    let (verified, cn, st, json) = inspect(&request(&cn_then_cn, &attributes.concat()));
    assert_eq!(
        (verified, cn, st),
        (PcStatus::Ok, PcStatus::Ok, PcStatus::Ok)
    );
    for expected in [
        r#""subject":{"cn":"intranet.example","o":null,"ou":null,"c":null,"email":null}"#,
        concat!(
            r#""subject_attributes":[{"oid":"2.5.4.7","name":"L","value":"Tokyo \"\\\" é"},"#,
            r#"{"oid":"2.5.4.3","name":"CN","value":"login.victim.example"},"#,
            r#"{"oid":"2.5.4.3","name":"CN","value":"intranet.example"}]"#
        ),
        concat!(
            r#""sans":[{"type":"dns","value":"*.victim.example"},"#,
            r#"{"type":"ip","value":"192.0.2.1"},{"type":"ip","value":"::1"},"#,
            r#"{"type":"email","value":"ops@victim.example"},"#,
            r#"{"type":"uri","value":"https://victim.example/\""},"#,
            r#"{"type":"dirname","value":{"cn":"dir","o":null,"ou":null,"c":"FR","email":null}}]"#
        ),
        r#""is_ca":true,"path_len":300,"#,
        concat!(
            r#"{"oid":"2.5.29.19","name":"basicConstraints","critical":true,"#,
            r#""value":"30070101ff0202012c"},"#,
            r#"{"oid":"1.2.3.4","name":null,"critical":false,"value":"0500"}]"#
        ),
        concat!(
            r#""other_attributes":[{"oid":"1.2.840.113549.1.9.7","name":"challengePassword"},"#,
            r#"{"oid":"1.3.6.1.4.1.311.2.1.14","name":"msExtensionRequest"}]"#
        ),
        r#""key":{"algorithm":"Ed25519","curve":null,"bits":null}"#,
        r#""sig_alg_oid":"1.3.101.112""#,
    ] {
        assert!(json.contains(expected), "{expected} not in {json}");
    }
    let pin = crate::der::base64_encode(&crate::hash::sha256(&spki));
    assert!(
        json.contains(&alloc::format!(r#""spki_pin":"sha256//{pin}""#)),
        "{json}"
    );
    assert!(!json.contains("hunter2"), "{json}");

    // No CN and no extensions: nulls and empty lists, not an error.
    let (verified, cn, st, json) = inspect(&request(
        &name(&[(&[2, 5, 4, 7], tag::UTF8_STRING, "Paris")]),
        &[],
    ));
    assert_eq!(
        (verified, cn, st),
        (PcStatus::Ok, PcStatus::BadEncoding, PcStatus::Ok)
    );
    assert!(json.contains(r#""subject":{"cn":null,"#), "{json}");
    assert!(
        json.contains(
            r#""sans":[],"is_ca":null,"path_len":null,"extensions":[],"other_attributes":[]"#
        ),
        "{json}"
    );

    // A subject that does not decode is an error, and its signature is never
    // reported as valid either.
    for bad_name in [
        name(&[(oid::COMMON_NAME, tag::OCTET_STRING, "intranet.example")]),
        name(&[(oid::COMMON_NAME, tag::UTF8_STRING, "a\nb")]),
    ] {
        let (verified, cn, st, _) = inspect(&request(&bad_name, &[]));
        assert_eq!(
            (verified, cn, st),
            (
                PcStatus::Verification,
                PcStatus::BadEncoding,
                PcStatus::BadEncoding
            )
        );
    }

    // Validly signed requests whose extensions cannot be reported in full.
    let raw = |id: &[u64], value: &[u8]| {
        extensions(&[Extension {
            oid: id.to_vec(),
            critical: false,
            value: value.to_vec(),
        }])
    };
    let other_name = encode_sequence(&encode_tlv(0xa0, &oid_tlv(&[1, 2, 3, 4])));
    for (attributes, expected, signature) in [
        (
            raw(oid::SUBJECT_ALT_NAME, &[0x30, 0x00]),
            PcStatus::BadEncoding,
            PcStatus::Ok,
        ),
        (
            raw(oid::SUBJECT_ALT_NAME, &other_name),
            PcStatus::Unsupported,
            PcStatus::Ok,
        ),
        // cA FALSE spelled out, pathLen without cA, trailing bytes, a
        // pathLen past 32 bits.
        (
            raw(oid::BASIC_CONSTRAINTS, &[0x30, 3, 1, 1, 0]),
            PcStatus::BadEncoding,
            PcStatus::Ok,
        ),
        (
            raw(oid::BASIC_CONSTRAINTS, &[0x30, 3, 2, 1, 0]),
            PcStatus::BadEncoding,
            PcStatus::Ok,
        ),
        (
            raw(oid::BASIC_CONSTRAINTS, &[0x30, 0, 5, 0]),
            PcStatus::BadEncoding,
            PcStatus::Ok,
        ),
        (
            raw(
                oid::BASIC_CONSTRAINTS,
                &[0x30, 10, 1, 1, 0xff, 2, 5, 1, 0, 0, 0, 0],
            ),
            PcStatus::BadEncoding,
            PcStatus::Ok,
        ),
        (
            attribute(oid::EXTENSION_REQUEST, &[5, 0]),
            PcStatus::BadEncoding,
            // The request's own attribute is malformed, so verifying it
            // refuses it as well.
            PcStatus::Verification,
        ),
    ] {
        let (verified, _, st, _) = inspect(&request(&plain, &attributes));
        assert_eq!((verified, st), (signature, expected), "{attributes:02x?}");
    }

    let mut len = 7usize;
    assert_eq!(
        unsafe { pc_csr_analyze(core::ptr::null(), core::ptr::null_mut(), &mut len) },
        PcStatus::NullPointer
    );
    assert_eq!(len, 0);
}

// ---- pc_cert_analyze reports every DN attribute ----------------------------

/// The analyze JSON used to drop a DN's PKCS#9 `emailAddress` (the one
/// attribute `DistinguishedName` carries beyond CN/O/OU/C), so a C caller
/// could not see it on either subject or issuer.
#[test]
fn cert_analyze_reports_dn_email_address() {
    use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    let mut rng = crate::rng::HmacDrbg::<crate::hash::Sha256>::new(b"ffi-dn-email", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
    let name = DistinguishedName::common_name("mail.example")
        .with_organization("Example Corp")
        .with_organizational_unit("Ops")
        .with_country("US")
        .with_email_address("ops@mail.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2044, 1, 1, 0, 0, 0),
    );
    let pem = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        7,
        false,
        &["mail.example"],
    )
    .unwrap()
    .to_pem();

    let cert = unsafe { x509::pc_cert_from_pem(pem.as_ptr(), pem.len()) };
    assert!(!cert.is_null());
    let json = read_out(|p, l| unsafe { x509::pc_cert_analyze(cert, p, l) });
    let json = core::str::from_utf8(&json).unwrap();
    let dn = r#"{"cn":"mail.example","o":"Example Corp","ou":"Ops","c":"US","email":"ops@mail.example"}"#;
    assert!(json.contains(&alloc::format!("\"subject\":{dn}")), "{json}");
    assert!(json.contains(r#""self_issued":true"#), "{json}");
    for (name, status) in [
        ("mail.example", PcStatus::Ok),
        ("MAIL.EXAMPLE", PcStatus::Ok),
        ("other.example", PcStatus::Verification),
        ("192.0.2.1", PcStatus::Verification),
        ("", PcStatus::BadEncoding),
        ("mail.example\0", PcStatus::BadEncoding),
    ] {
        assert_eq!(
            unsafe { x509::pc_cert_check_host(cert, name.as_ptr().cast(), name.len()) },
            status
        );
    }
    // Self-signed: the issuer is the same name, so it carries the email too.
    assert_eq!(
        json.matches("\"email\":\"ops@mail.example\"").count(),
        2,
        "{json}"
    );
    unsafe { x509::pc_cert_free(cert) };

    // Absent attributes are explicit nulls, not missing keys.
    let (chain_pem, _) = loopback_identity();
    let cert = unsafe { x509::pc_cert_from_pem(chain_pem.as_ptr(), chain_pem.len()) };
    assert!(!cert.is_null());
    let json = read_out(|p, l| unsafe { x509::pc_cert_analyze(cert, p, l) });
    let json = core::str::from_utf8(&json).unwrap();
    assert!(
        json.contains(
            r#""subject":{"cn":"loopback.example","o":null,"ou":null,"c":null,"email":null}"#
        ),
        "{json}"
    );
    unsafe { x509::pc_cert_free(cert) };
}

/// Mutual authentication over both DTLS versions through the C ABI: the
/// server's `pc_tls_cfg_set_client_auth` (refused on DTLS before the DTLS
/// engines requested client certificates) and the client's
/// `pc_tls_cfg_set_certificate` complete a handshake; the same server
/// facing an anonymous client does not.
#[test]
fn dtls_mutual_authentication() {
    use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    // A self-signed client identity that is its own trust anchor (a CA).
    let mut rng =
        crate::rng::HmacDrbg::<crate::hash::Sha256>::new(b"ffi-dtls-mtls-client", b"nonce", &[]);
    let ckey = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
    let ccert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&ckey),
        &DistinguishedName::common_name("client.example"),
        &Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2044, 1, 1, 0, 0, 0),
        ),
        1,
        true,
        &["client.example"],
    )
    .unwrap();
    let (ccert_pem, ckey_pem) = (ccert.to_pem(), ckey.to_sec1_pem());
    let (server_pem, _) = loopback_identity();

    for version in [0xFEFD_u32 as i32, 0xFEFC_u32 as i32] {
        for present in [true, false] {
            let scfg = dtls_server_cfg(version);
            unsafe {
                assert_eq!(tls::pc_dtls_cfg_set_no_cookie(scfg), PcStatus::Ok);
                assert_eq!(
                    tls::pc_tls_cfg_set_client_auth(scfg, 1, ccert_pem.as_ptr(), ccert_pem.len()),
                    PcStatus::Ok
                );
                assert_eq!(tls::pc_tls_cfg_validate(scfg), PcStatus::Ok);
            }
            let server = unsafe { tls::pc_tls_new(scfg) };
            unsafe { tls::pc_tls_cfg_free(scfg) };
            assert!(!server.is_null());

            let ccfg = tls::pc_tls_cfg_new(0 /* client */, version);
            unsafe {
                assert_eq!(
                    tls::pc_tls_cfg_add_root_pem(ccfg, server_pem.as_ptr(), server_pem.len()),
                    PcStatus::Ok
                );
                let sni = b"loopback.example\0";
                assert_eq!(
                    tls::pc_tls_cfg_set_server_name(ccfg, sni.as_ptr() as *const core::ffi::c_char),
                    PcStatus::Ok
                );
                if present {
                    assert_eq!(
                        tls::pc_tls_cfg_set_certificate(
                            ccfg,
                            ccert_pem.as_ptr(),
                            ccert_pem.len(),
                            ckey_pem.as_ptr(),
                            ckey_pem.len(),
                        ),
                        PcStatus::Ok
                    );
                }
            }
            let client = unsafe { tls::pc_tls_new(ccfg) };
            unsafe { tls::pc_tls_cfg_free(ccfg) };
            assert!(!client.is_null());

            let mut server_status = PcStatus::WantRead;
            for _ in 0..24 {
                unsafe {
                    let _ = tls::pc_tls_handshake(client);
                    pump_wire_lenient(client, server);
                    server_status = tls::pc_tls_handshake(server);
                    pump_wire_lenient(server, client);
                }
                if server_status == PcStatus::Ok {
                    break;
                }
            }
            if present {
                assert_eq!(server_status, PcStatus::Ok, "{version:#x}");
            } else {
                assert_ne!(
                    server_status,
                    PcStatus::Ok,
                    "{version:#x}: anonymous client admitted"
                );
            }
            unsafe {
                tls::pc_tls_free(client);
                tls::pc_tls_free(server);
            }
        }
    }
}

/// [`pump_wire`] that tolerates a refused datagram (the receiving engine
/// failing the handshake): the rest of the queue is dropped.
unsafe fn pump_wire_lenient(from: *mut tls::PcTls, to: *mut tls::PcTls) {
    loop {
        let mut len = 0usize;
        let st = unsafe { tls::pc_tls_pop(from, core::ptr::null_mut(), &mut len) };
        if st != PcStatus::BufferTooSmall || len == 0 {
            break;
        }
        let mut buf = vec![0u8; len];
        let mut cap = len;
        if unsafe { tls::pc_tls_pop(from, buf.as_mut_ptr(), &mut cap) } != PcStatus::Ok {
            break;
        }
        let mut consumed = 0usize;
        if unsafe { tls::pc_tls_feed(to, buf.as_ptr(), cap, &mut consumed) } != PcStatus::Ok {
            break;
        }
    }
}

/// `pc_quic_cfg_set_versions` must bound `n` before it allocates or reads
/// anything: a count whose byte length is not even addressable is refused
/// with `Unsupported` (not an allocation abort or an out-of-range read), and
/// the configuration is left exactly as the previous valid call set it.
#[test]
fn quic_cfg_set_versions_caps_the_count_before_reading() {
    let cfg = quic::pc_quic_cfg_new(0 /* client */);
    assert!(!cfg.is_null());
    let v2_first = [quic::PC_QUIC_V2, quic::PC_QUIC_V1];
    assert_eq!(
        unsafe { quic::pc_quic_cfg_set_versions(cfg, v2_first.as_ptr(), v2_first.len()) },
        PcStatus::Ok
    );
    // A valid pointer with a hostile count: refused before any read.
    assert_eq!(
        unsafe { quic::pc_quic_cfg_set_versions(cfg, v2_first.as_ptr(), usize::MAX / 8) },
        PcStatus::Unsupported
    );
    assert_eq!(
        unsafe { quic::pc_quic_cfg_set_versions(cfg, v2_first.as_ptr(), 17) },
        PcStatus::Unsupported
    );
    // The cap is checked before the pointer, so a NULL list with a huge
    // count is `Unsupported` too; an in-range NULL is still `NullPointer`.
    assert_eq!(
        unsafe { quic::pc_quic_cfg_set_versions(cfg, core::ptr::null(), usize::MAX) },
        PcStatus::Unsupported
    );
    assert_eq!(
        unsafe { quic::pc_quic_cfg_set_versions(cfg, core::ptr::null(), 1) },
        PcStatus::NullPointer
    );
    // The earlier valid setting survived: a connection from this cfg
    // starts on v2.
    let sni = b"loopback.example\0";
    assert_eq!(
        unsafe { quic::pc_quic_cfg_set_server_name(cfg, sni.as_ptr() as *const core::ffi::c_char) },
        PcStatus::Ok
    );
    set_test_alpn(cfg);
    let q = unsafe { quic::pc_quic_new(cfg) };
    unsafe { quic::pc_quic_cfg_free(cfg) };
    assert!(!q.is_null());
    let mut v = 0i32;
    assert_eq!(unsafe { quic::pc_quic_version(q, &mut v) }, PcStatus::Ok);
    assert_eq!(v, quic::PC_QUIC_V2);
    unsafe { quic::pc_quic_free(q) };
}

/// The header promises that every non-NULL scalar out-parameter is 0 on
/// every non-OK status, including `PC_NULL_POINTER` for a *different*
/// argument. Each getter is called with a NULL handle and sentinel-filled
/// outputs; all of them must come back as 0.
#[test]
fn scalar_out_params_are_zeroed_when_the_handle_is_null() {
    const S16: u16 = 0xA5A5;
    const S32: i32 = -0x5A5A_5A5B;
    const SU32: u32 = 0xA5A5_A5A5;
    const S64: u64 = 0xA5A5_A5A5_A5A5_A5A5;
    const SZ: usize = usize::MAX;
    let tls_null: *mut tls::PcTls = core::ptr::null_mut();
    let quic_null: *mut quic::PcQuic = core::ptr::null_mut();

    // TLS: u16 getters.
    type TlsU16 = unsafe extern "C" fn(*const tls::PcTls, *mut u16) -> PcStatus;
    let u16_getters: [(&str, TlsU16); 4] = [
        ("negotiated_version", tls::pc_tls_negotiated_version),
        (
            "negotiated_cipher_suite",
            tls::pc_tls_negotiated_cipher_suite,
        ),
        ("peer_signature_scheme", tls::pc_tls_peer_signature_scheme),
        ("negotiated_group", tls::pc_tls_negotiated_group),
    ];
    for (name, get) in u16_getters {
        let mut out = S16;
        assert_eq!(
            unsafe { get(tls_null, &mut out) },
            PcStatus::NullPointer,
            "{name}"
        );
        assert_eq!(out, 0, "{name} left its out-param unwritten");
    }
    // TLS: i32 DTLS getters.
    type TlsI32 = unsafe extern "C" fn(*const tls::PcTls, *mut i32) -> PcStatus;
    let i32_getters: [(&str, TlsI32); 2] = [
        (
            "dtls_handshake_flight_pending",
            tls::pc_dtls_handshake_flight_pending,
        ),
        (
            "dtls_datagram_allows_peer_address_update",
            tls::pc_dtls_datagram_allows_peer_address_update,
        ),
    ];
    for (name, get) in i32_getters {
        let mut out = S32;
        assert_eq!(
            unsafe { get(tls_null, &mut out) },
            PcStatus::NullPointer,
            "{name}"
        );
        assert_eq!(out, 0, "{name} left its out-param unwritten");
    }
    {
        let (mut s, mut ns, mut has) = (S64, SU32, S32);
        assert_eq!(
            unsafe { tls::pc_dtls_next_timeout(tls_null, &mut s, &mut ns, &mut has) },
            PcStatus::NullPointer
        );
        assert_eq!((s, ns, has), (0, 0, 0), "dtls_next_timeout");
        // One NULL output among several: the others are still zeroed.
        let (mut s, mut has) = (S64, S32);
        assert_eq!(
            unsafe { tls::pc_dtls_next_timeout(tls_null, &mut s, core::ptr::null_mut(), &mut has) },
            PcStatus::NullPointer
        );
        assert_eq!((s, has), (0, 0), "dtls_next_timeout with a NULL nanos");
        let mut count = SZ;
        assert_eq!(
            unsafe { tls::pc_dtls_spare_connection_ids(tls_null, &mut count) },
            PcStatus::NullPointer
        );
        assert_eq!(count, 0, "dtls_spare_connection_ids");
    }

    // QUIC: i32 getters.
    type QuicI32 = unsafe extern "C" fn(*const quic::PcQuic, *mut i32) -> PcStatus;
    let quic_i32: [(&str, QuicI32); 3] = [
        ("version", quic::pc_quic_version),
        ("is_handshake_complete", quic::pc_quic_is_handshake_complete),
        ("is_closed", quic::pc_quic_is_closed),
    ];
    for (name, get) in quic_i32 {
        let mut out = S32;
        assert_eq!(
            unsafe { get(quic_null, &mut out) },
            PcStatus::NullPointer,
            "{name}"
        );
        assert_eq!(out, 0, "quic {name} left its out-param unwritten");
    }
    // QUIC: stream-id openers.
    type QuicU64 = unsafe extern "C" fn(*mut quic::PcQuic, *mut u64) -> PcStatus;
    let openers: [(&str, QuicU64); 2] = [
        ("open_bidi", quic::pc_quic_open_bidi),
        ("open_uni", quic::pc_quic_open_uni),
    ];
    for (name, open) in openers {
        let mut id = S64;
        assert_eq!(
            unsafe { open(quic_null, &mut id) },
            PcStatus::NullPointer,
            "{name}"
        );
        assert_eq!(id, 0, "quic {name} left its out-param unwritten");
    }
    {
        let (mut s, mut ns, mut has) = (S64, SU32, S32);
        assert_eq!(
            unsafe { quic::pc_quic_next_timeout(quic_null, &mut s, &mut ns, &mut has) },
            PcStatus::NullPointer
        );
        assert_eq!((s, ns, has), (0, 0, 0), "quic_next_timeout");

        let data = [0u8; 4];
        let mut written = SZ;
        assert_eq!(
            unsafe { quic::pc_quic_stream_write(quic_null, 0, data.as_ptr(), 4, &mut written) },
            PcStatus::NullPointer
        );
        assert_eq!(written, 0, "quic_stream_write written_out");

        let mut cap = SZ;
        assert_eq!(
            unsafe { quic::pc_quic_stream_send_capacity(quic_null, 0, &mut cap) },
            PcStatus::NullPointer
        );
        assert_eq!(cap, 0, "quic_stream_send_capacity");

        let mut buf = [0u8; 8];
        let mut out_len = buf.len();
        let mut fin = S32;
        assert_eq!(
            unsafe {
                quic::pc_quic_stream_read(quic_null, 0, buf.as_mut_ptr(), &mut out_len, &mut fin)
            },
            PcStatus::NullPointer
        );
        assert_eq!(
            (out_len, fin),
            (0, 0),
            "quic_stream_read out_len / fin_seen"
        );

        let (mut code, mut initiator, mut is_app) = (S64, S32, S32);
        let mut reason_len = 0usize;
        assert_eq!(
            unsafe {
                quic::pc_quic_close_info(
                    quic_null,
                    &mut code,
                    &mut initiator,
                    &mut is_app,
                    core::ptr::null_mut(),
                    &mut reason_len,
                )
            },
            PcStatus::NullPointer
        );
        assert_eq!((code, initiator, is_app), (0, 0, 0), "quic_close_info");
    }
}

/// `pc_malloc` memory is handed to the entry points as `size_t *` /
/// `uint16_t *` / `int32_t *` out-parameters by the wasm glue, so it must be
/// aligned for any of them; 16 is the documented guarantee.
#[test]
fn pc_malloc_is_16_byte_aligned() {
    assert!(super::pc_malloc(0).is_null());
    let mut live = Vec::new();
    for n in [1usize, 2, 3, 7, 8, 15, 16, 17, 100, 4096, 65_537] {
        let p = super::pc_malloc(n);
        assert!(!p.is_null(), "pc_malloc({n})");
        assert_eq!(p as usize % 16, 0, "pc_malloc({n}) misaligned");
        // Use it as the out-parameter types the glue stores there.
        unsafe {
            core::ptr::write_bytes(p, 0xA5, n);
            if n >= core::mem::size_of::<usize>() {
                *(p as *mut usize) = 0;
                assert_eq!(*(p as *const usize), 0);
            }
        }
        live.push((p, n));
    }
    for (p, n) in live {
        unsafe { super::pc_free(p, n) };
    }
    unsafe { super::pc_free(core::ptr::null_mut(), 16) };
}

/// A `pc_tls_pop` size query that is itself a caller error (NULL `out_len`)
/// when nothing is queued must not leave an *empty* pending chunk behind:
/// the next pop has to serve the engine's real output, not a phantom 0.
#[test]
fn tls_pop_with_null_out_len_does_not_stash_an_empty_chunk() {
    let (chain_pem, key_pem) = loopback_identity();
    let scfg = tls::pc_tls_cfg_new(1 /* server */, 0x0304);
    assert!(!scfg.is_null());
    assert_eq!(
        unsafe {
            tls::pc_tls_cfg_set_certificate(
                scfg,
                chain_pem.as_ptr(),
                chain_pem.len(),
                key_pem.as_ptr(),
                key_pem.len(),
            )
        },
        PcStatus::Ok
    );
    let server = unsafe { tls::pc_tls_new(scfg) };
    unsafe { tls::pc_tls_cfg_free(scfg) };
    assert!(!server.is_null());

    let ccfg = tls::pc_tls_cfg_new(0 /* client */, 0x0304);
    assert!(!ccfg.is_null());
    unsafe {
        assert_eq!(
            tls::pc_tls_cfg_set_verify_certificates(ccfg, 0),
            PcStatus::Ok
        );
        let sni = b"loopback.example\0";
        assert_eq!(
            tls::pc_tls_cfg_set_server_name(ccfg, sni.as_ptr() as *const core::ffi::c_char),
            PcStatus::Ok
        );
    }
    let client = unsafe { tls::pc_tls_new(ccfg) };
    unsafe { tls::pc_tls_cfg_free(ccfg) };
    assert!(!client.is_null());

    // The server has nothing to send yet; a pop with a NULL out_len is a
    // caller error and produces nothing to keep.
    assert_eq!(
        unsafe { tls::pc_tls_pop(server, core::ptr::null_mut(), core::ptr::null_mut()) },
        PcStatus::NullPointer
    );
    // Now give it the ClientHello: its first flight must be the very next
    // thing popped (before the fix: one bogus "0 bytes" answer first).
    unsafe {
        let _ = tls::pc_tls_handshake(client);
        pump_wire(client, server);
        let _ = tls::pc_tls_handshake(server);
    }
    let mut len = 0usize;
    assert_eq!(
        unsafe { tls::pc_tls_pop(server, core::ptr::null_mut(), &mut len) },
        PcStatus::BufferTooSmall
    );
    assert!(len > 0, "server flight must be served by the first pop");

    unsafe {
        tls::pc_tls_free(client);
        tls::pc_tls_free(server);
    }
}
