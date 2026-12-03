//! Key generation, signing and verification (spec §2.4, Algorithms 2–4)
//! and the grinding challenge (spec §2.5.2).

use alloc::vec;
use alloc::vec::Vec;

use super::blc;
use super::field::{get_base, lift};
use super::params::{MAX_LDA, MAX_TAU, Params};
use super::piop;
use super::sym::{Enc, Xof, xof};

/// XOF domain separators (spec Table 3).
const DOM_COM2: u8 = 0x01;
const DOM_PRESIG_ID: u8 = 0x02;
const DOM_MSG_HASH: u8 = 0x03;
const DOM_SIG_ID: u8 = 0x04;
const DOM_CHALLENGE: u8 = 0x05;
const DOM_ISTAR: u8 = 0x06;

/// The witness `x` (serialized) lifted to K.
fn lifted(p: &Params, x: &[u8]) -> Vec<u16> {
    (0..p.n)
        .map(|j| lift(p.base_bits, get_base(p.base_bits, x, j)))
        .collect()
}

/// `KeyGen` from its two random inputs: writes `pk = mseed_eq ‖ ŷ` and
/// `sk = pk ‖ x` (the full `sk` buffer, `sk_size` bytes).
pub(crate) fn keygen(p: &Params, x: &[u8], mseed_eq: &[u8], sk: &mut [u8]) {
    let lda = p.lda;
    let pk_len = p.pk_size();
    sk[..2 * lda].copy_from_slice(&mseed_eq[..2 * lda]);
    let mut xl = lifted(p, x);
    piop::compute_y(p, mseed_eq, &xl, &mut sk[2 * lda..pk_len]);
    crate::zeroize::Zeroize::zeroize(&mut xl);
    sk[pk_len..pk_len + p.x_bytes()].copy_from_slice(&x[..p.x_bytes()]);
}

/// The nonce-independent part of `DeriveChallenge`.
struct ChallengeCtx {
    g0: [u8; MAX_LDA],
    g1: [u8; MAX_LDA],
    enc0: Enc,
    enc1: Enc,
}

impl ChallengeCtx {
    fn new(p: &Params, sig_id: &[u8]) -> Self {
        let lda = p.lda;
        let mut ex = [0u8; 4 * MAX_LDA];
        xof(p, DOM_CHALLENGE, &[sig_id], &mut ex[..4 * lda - 8]);
        let mut g0 = [0u8; MAX_LDA];
        let mut g1 = [0u8; MAX_LDA];
        g0[..lda - 4].copy_from_slice(&ex[..lda - 4]);
        g1[..lda - 4].copy_from_slice(&ex[lda - 4..2 * lda - 8]);
        let mut k0 = [0u8; MAX_LDA];
        let mut k1 = [0u8; MAX_LDA];
        k0[..lda].copy_from_slice(&ex[2 * lda - 8..3 * lda - 8]);
        k1[..lda].copy_from_slice(&ex[3 * lda - 8..4 * lda - 8]);
        k0[lda - 1] = (k0[lda - 1] & 0x3f) ^ 0x80;
        k1[lda - 1] = (k1[lda - 1] & 0x3f) ^ 0xc0;
        ChallengeCtx {
            g0,
            g1,
            enc0: Enc::new(lda, &k0),
            enc1: Enc::new(lda, &k1),
        }
    }

    /// `DeriveChallenge` for the nonces `first..first + count`, stopping at
    /// the first one that yields a valid challenge.
    fn search(
        &self,
        p: &Params,
        sig_id: &[u8],
        first: u32,
        count: u32,
    ) -> Option<(u32, [u16; MAX_TAU])> {
        const B: usize = 64;
        let lda = p.lda;
        let mut c0 = [0u8; B * MAX_LDA];
        let mut c1 = [0u8; B * MAX_LDA];
        let mut done = 0u32;
        while done < count {
            let cnt = (count - done).min(B as u32) as usize;
            for i in 0..cnt {
                let nonce = (first + done + i as u32).to_le_bytes();
                let b0 = &mut c0[i * lda..(i + 1) * lda];
                b0[..lda - 4].copy_from_slice(&self.g0[..lda - 4]);
                b0[lda - 4..].copy_from_slice(&nonce);
                let b1 = &mut c1[i * lda..(i + 1) * lda];
                b1[..lda - 4].copy_from_slice(&self.g1[..lda - 4]);
                b1[lda - 4..].copy_from_slice(&nonce);
            }
            self.enc0.encrypt(&mut c0[..cnt * lda]);
            self.enc1.encrypt(&mut c1[..cnt * lda]);
            for i in 0..cnt {
                let nonce = first + done + i as u32;
                let (a, b) = (&c0[i * lda..(i + 1) * lda], &c1[i * lda..(i + 1) * lda]);
                if let Some(is) = finish_challenge(p, sig_id, nonce, a, b) {
                    return Some((nonce, is));
                }
            }
            done += cnt as u32;
        }
        None
    }
}

/// The nonce-dependent tail of `DeriveChallenge`, from `c0`, `c1`.
fn finish_challenge(
    p: &Params,
    sig_id: &[u8],
    nonce: u32,
    c0: &[u8],
    c1: &[u8],
) -> Option<[u16; MAX_TAU]> {
    let val =
        (c0[0] ^ c1[0]) as u32 | ((c0[1] ^ c1[1]) as u32) << 8 | ((c0[2] ^ c1[2]) as u32) << 16;
    if val & ((1u32 << (p.w - 1)) - 1) != 0 {
        return None;
    }
    let mut raw = [0u8; 2 * MAX_TAU];
    xof(
        p,
        DOM_ISTAR,
        &[sig_id, &nonce.to_le_bytes(), &c0[..p.lda], &c1[..p.lda]],
        &mut raw[..2 * p.tau],
    );
    let mut i_star = [0u16; MAX_TAU];
    for e in 0..p.tau {
        i_star[e] = u16::from_le_bytes([raw[2 * e], raw[2 * e + 1]]) % p.nn() as u16;
    }
    if !blc::is_valid_challenge(p, &i_star[..p.tau]) {
        return None;
    }
    Some(i_star)
}

/// `Hash1`…`Hash4`: `sig_id` from `pk`, `com1`, the α lines and `msg`.
fn sig_id(p: &Params, pk: &[u8], com1: &[u8], alpha: &[u8], msg: &[u8], out: &mut [u8]) {
    let l2 = 2 * p.lda;
    let mut com2 = [0u8; 2 * MAX_LDA];
    xof(p, DOM_COM2, &[alpha], &mut com2[..l2]);
    let mut mh = [0u8; 2 * MAX_LDA];
    xof(p, DOM_MSG_HASH, &[msg], &mut mh[..l2]);
    let mut presig = [0u8; 2 * MAX_LDA];
    let mut h = Xof::new(p, DOM_PRESIG_ID);
    h.update(pk);
    h.update(com1);
    h.update(&com2[..l2]);
    h.finish_into(&mut presig[..l2]);
    xof(p, DOM_SIG_ID, &[&presig[..l2], &mh[..l2]], &mut out[..l2]);
}

/// `Sign(sk, msg)` with the given `mseed` and `salt`. Returns `false` (the
/// specification's `⊥`) if no nonce yields a valid challenge.
pub(crate) fn sign(
    p: &Params,
    sk: &[u8],
    msg: &[u8],
    mseed: &[u8],
    salt: &[u8],
    sig: &mut [u8],
) -> bool {
    let lda = p.lda;
    let pk = &sk[..p.pk_size()];
    let x = &sk[p.pk_size()..p.sk_size()];
    let mseed_eq = &pk[..2 * lda];

    // The salt is published in the signature.
    crate::ct::declassify(&salt[..lda]);

    let committed = blc::commit(p, salt, mseed, x);
    let mut xl = lifted(p, x);
    let ub = p.u_bytes();
    let mut alpha = vec![0u8; p.tau * 2 * ub];
    piop::compute_alpha(
        p,
        mseed_eq,
        &committed.com1,
        &committed.lines,
        &xl,
        &mut alpha,
    );
    crate::zeroize::Zeroize::zeroize(&mut xl);

    let (id, rest) = sig.split_at_mut(2 * lda);
    sig_id(p, pk, &committed.com1, &alpha, msg, id);
    // sig_id is the first field of the signature.
    crate::ct::declassify(id);
    let ctx = ChallengeCtx::new(p, id);
    let Some((nonce, i_star)) = ctx.search(p, id, 0, u32::MAX) else {
        return false;
    };
    let (s, rest) = rest.split_at_mut(lda);
    s.copy_from_slice(&salt[..lda]);
    let (nb, opening) = rest.split_at_mut(4);
    nb.copy_from_slice(&nonce.to_le_bytes());
    let ok = blc::open(p, salt, &committed, &i_star[..p.tau], &alpha, opening);
    crate::zeroize::Zeroize::zeroize(&mut alpha);
    ok
}

/// `Verif(pk, msg, sig)`.
pub(crate) fn verify(p: &Params, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let lda = p.lda;
    if pk.len() != p.pk_size() || sig.len() != p.sig_size() {
        return false;
    }
    let (mseed_eq, y) = pk.split_at(2 * lda);
    let (id, rest) = sig.split_at(2 * lda);
    let (salt, rest) = rest.split_at(lda);
    let (nb, opening) = rest.split_at(4);
    let nonce = u32::from_le_bytes(nb.try_into().expect("4 bytes"));

    let ctx = ChallengeCtx::new(p, id);
    let Some((_, i_star)) = ctx.search(p, id, nonce, 1) else {
        return false;
    };
    let Some(ev) = blc::eval(p, salt, opening, &i_star[..p.tau]) else {
        return false;
    };
    let ub = p.u_bytes();
    let mut alpha = vec![0u8; p.tau * 2 * ub];
    piop::recompute_alpha(
        p, mseed_eq, y, &ev.com1, &ev.lines, &ev.r, &ev.alpha1, &mut alpha,
    );
    let mut id2 = [0u8; 2 * MAX_LDA];
    sig_id(p, pk, &ev.com1, &alpha, msg, &mut id2);
    bool::from(crate::ct::ConstantTimeEq::ct_eq(&id2[..2 * lda], id))
}
