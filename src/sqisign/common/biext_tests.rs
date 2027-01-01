//! Differential test against the reference implementation: for E0 and the
//! first 7 KAT public-key curves, three `e` values each (the full torsion,
//! the challenge and the response lengths), a pseudo-random basis change is
//! applied to the canonical full basis and both `pairing_dlog_2_tate` and
//! `pairing_reduced_tate` are run. All outputs (and the curve normalisation
//! side effect) are hashed with SHAKE-256 and compared with the digest the
//! reference produced on the same inputs.

use super::super::ec::{ec_biscalar_mul, ec_curve_to_basis_2f_to_hint, ec_dbl_iter_basis};
use super::super::params::{CHALLENGE_BITS, FP2_ENCODED_BYTES, RESPONSE_BITS};
use super::*;
use crate::hash::{ExtendableOutput, Shake256, XofReader};

const KAT1: &str = include_str!("../../../testdata/sqisign/lvl1.kat");
const KAT3: &str = include_str!("../../../testdata/sqisign/lvl3.kat");
const KAT5: &str = include_str!("../../../testdata/sqisign/lvl5.kat");

struct Xs(u64);

impl Xs {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
}

fn mask_f(s: &mut Scal) {
    let f = TORSION_EVEN_POWER;
    for (i, w) in s.iter_mut().enumerate() {
        let lo = i * 64;
        if lo >= f {
            *w = 0;
        } else if f - lo < 64 {
            *w &= (1u64 << (f - lo)) - 1;
        }
    }
}

fn rand_scalar(x: &mut Xs) -> Scal {
    let mut s = [0u64; NWORDS_ORDER];
    for w in s.iter_mut() {
        *w = x.next();
    }
    mask_f(&mut s);
    s
}

fn sub_mod(a: &Scal, b: &Scal) -> Scal {
    let mut r = [0u64; NWORDS_ORDER];
    let mut borrow = 0u128;
    for i in 0..NWORDS_ORDER {
        let d = (a[i] as u128).wrapping_sub(b[i] as u128 + borrow);
        r[i] = d as u64;
        borrow = (d >> 64) & 1;
    }
    mask_f(&mut r);
    r
}

fn hexbyte(s: &[u8], i: usize) -> u8 {
    let h = |c: u8| (c as char).to_digit(16).unwrap() as u8;
    (h(s[2 * i]) << 4) | h(s[2 * i + 1])
}

#[test]
fn biext_matches_reference_digest() {
    let (kat, expected) = match TORSION_EVEN_POWER {
        324 => (
            KAT1,
            "aa84bad1bc111496ad8beacf3f8ef760401b64e0fbe4bc6d8a17d2bc8d5322f8",
        ),
        500 => (
            KAT3,
            "9a09d3b6d8a7753e76143a69e38cec416baaad23fa0e33289799943c8c957e72",
        ),
        _ => (
            KAT5,
            "a62db832957bbb72dd30d1b282f53892c5d58d859ac75d096404e08e1d23353c",
        ),
    };
    let mut curves = [Fp2::ZERO; 8];
    let mut nc = 1;
    for line in kat
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .take(7)
    {
        let b = line.as_bytes();
        let mut enc = [0u8; FP2_ENCODED_BYTES];
        for (i, e) in enc.iter_mut().enumerate() {
            *e = hexbyte(b, i);
        }
        curves[nc] = Fp2::decode(&enc).0;
        nc += 1;
    }
    let mut x = Xs(0x9E3779B97F4A7C15 ^ TORSION_EVEN_POWER as u64);
    let es = [TORSION_EVEN_POWER, CHALLENGE_BITS + 2, RESPONSE_BITS + 2];
    let f = TORSION_EVEN_POWER;
    let mut h = Shake256::new();
    let le = |s: &Scal, h: &mut Shake256| {
        for w in s.iter() {
            h.update(&w.to_le_bytes());
        }
    };
    for a in curves.iter().take(nc) {
        for &e in es.iter() {
            let mut ec = EcCurve::INIT;
            ec.a = *a;
            let (pq, _) = ec_curve_to_basis_2f_to_hint(&mut ec, f, 0).unwrap();
            let sa = rand_scalar(&mut x);
            let sb = rand_scalar(&mut x);
            let sc = rand_scalar(&mut x);
            let sd = rand_scalar(&mut x);
            let t1 = sub_mod(&sa, &sc);
            let t2 = sub_mod(&sb, &sd);
            let r = ec_biscalar_mul(&sa, &sb, f, &pq, &ec);
            let s = ec_biscalar_mul(&sc, &sd, f, &pq, &ec);
            let rms = ec_biscalar_mul(&t1, &t2, f, &pq, &ec);
            let ok = r.is_some() && s.is_some() && rms.is_some();
            h.update(&[ok as u8]);
            if !ok {
                continue;
            }
            let rs = EcBasis {
                p: r.unwrap(),
                q: s.unwrap(),
                pmq: rms.unwrap(),
            };
            let rs = ec_dbl_iter_basis(&rs, f - e, &mut ec);
            let mut e2 = ec;
            let (r1, r2, s1, s2) = pairing_dlog_2_tate(&pq, &rs, &mut e2, e as i32).unwrap();
            le(&r1, &mut h);
            le(&r2, &mut h);
            le(&s1, &mut h);
            le(&s2, &mut h);
            let mut enc = [0u8; FP2_ENCODED_BYTES];
            e2.a.encode(&mut enc);
            h.update(&enc);
            let b = ec_dbl_iter_basis(&pq, f - e, &mut ec);
            let mut e3 = ec;
            let t = pairing_reduced_tate(e as u32, &b.p, &b.q, &b.pmq, &mut e3);
            t.encode(&mut enc);
            h.update(&enc);
        }
    }
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    let mut hex = [0u8; 64];
    for (i, b) in out.iter().enumerate() {
        let d = b"0123456789abcdef";
        hex[2 * i] = d[(b >> 4) as usize];
        hex[2 * i + 1] = d[(b & 15) as usize];
    }
    assert_eq!(nc, 8);
    assert_eq!(core::str::from_utf8(&hex).unwrap(), expected);
}
