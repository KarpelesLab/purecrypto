"""Independent RFC 10073 composite ML-DSA checker (pyca/cryptography only).
Driven by run.sh in this directory.

usage: xcheck.py ALG key.pem pub.pem msg sig cert.crt out_sig
  - checks pub.pem == public key derived from key.pem (seed + ECPrivateKey)
  - verifies `sig` over `msg` (empty ctx)
  - verifies cert.crt's self-signature
  - writes a pyca-produced composite signature over `msg` to out_sig
"""
import base64, hashlib, sys
from cryptography.hazmat.primitives.asymmetric import mldsa, ec, ed25519, ed448
from cryptography.hazmat.primitives import hashes, serialization

PREFIX = b"CompositeAlgorithmSignatures2025"
ALGS = {
    # name: (oid last arc, mldsa class, pk len, sig len, trad, PH)
    "MLDSA65-ECDSA-P384-SHA512": (46, mldsa.MLDSA65PrivateKey, 1952, 3309, ("ec", ec.SECP384R1(), hashes.SHA384()), "sha512"),
    "MLDSA87-ECDSA-P384-SHA512": (49, mldsa.MLDSA87PrivateKey, 2592, 4627, ("ec", ec.SECP384R1(), hashes.SHA384()), "sha512"),
    "MLDSA87-ECDSA-P521-SHA512": (54, mldsa.MLDSA87PrivateKey, 2592, 4627, ("ec", ec.SECP521R1(), hashes.SHA512()), "sha512"),
    "MLDSA87-Ed448-SHAKE256": (51, mldsa.MLDSA87PrivateKey, 2592, 4627, ("ed448",), "shake256"),
    "MLDSA65-Ed25519-SHA512": (48, mldsa.MLDSA65PrivateKey, 1952, 3309, ("ed25519",), "sha512"),
}

def der(buf, i=0):
    """Returns (tag, content_start, content_end, next)."""
    t = buf[i]; l = buf[i + 1]; j = i + 2
    if l & 0x80:
        n = l & 0x7F; l = int.from_bytes(buf[j:j + n], "big"); j += n
    return t, j, j + l, j + l

def pem(path, label):
    s = open(path).read()
    b = s.split(f"-----BEGIN {label}-----")[1].split(f"-----END {label}-----")[0]
    return base64.b64decode("".join(b.split()))

def mprime(name, msg, ctx=b""):
    ph = hashlib.sha512(msg).digest() if ALGS[name][5] == "sha512" else hashlib.shake_256(msg).digest(64)
    return PREFIX + ("COMPSIG-" + name).encode() + bytes([len(ctx)]) + ctx + ph

def load(name, keypem):
    p8 = pem(keypem, "PRIVATE KEY")
    _, s, e, _ = der(p8)                      # PrivateKeyInfo
    _, _, _, n = der(p8, s)                   # version
    t, a0, a1, n = der(p8, n)                 # algid
    _, o0, o1, _ = der(p8, a0)
    assert p8[o1 - 1] == ALGS[name][0], "OID arc"
    assert o1 == a1, "algid parameters must be absent"
    _, k0, k1, n = der(p8, n)                 # privateKey OCTET STRING
    assert n == e
    raw = p8[k0:k1]
    seed, trad = raw[:32], raw[32:]
    msk = ALGS[name][1].from_seed_bytes(seed)
    kind = ALGS[name][4][0]
    if kind == "ec":
        tsk = serialization.load_der_private_key(trad, None)
        tpk = tsk.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    elif kind == "ed448":
        tsk = ed448.Ed448PrivateKey.from_private_bytes(trad)
        tpk = tsk.public_key().public_bytes_raw()
    else:
        tsk = ed25519.Ed25519PrivateKey.from_private_bytes(trad)
        tpk = tsk.public_key().public_bytes_raw()
    return msk, tsk, msk.public_key().public_bytes_raw() + tpk

def verify(name, pk, msg, sig, ctx=b""):
    _, cls, pklen, siglen, trad, _ = ALGS[name]
    m = mprime(name, msg, ctx)
    label = ("COMPSIG-" + name).encode()
    mpk = {mldsa.MLDSA65PrivateKey: mldsa.MLDSA65PublicKey, mldsa.MLDSA87PrivateKey: mldsa.MLDSA87PublicKey}[cls]
    mpk.from_public_bytes(pk[:pklen]).verify(sig[:siglen], m, label)
    if trad[0] == "ec":
        ec.EllipticCurvePublicKey.from_encoded_point(trad[1], pk[pklen:]).verify(sig[siglen:], m, ec.ECDSA(trad[2]))
    elif trad[0] == "ed448":
        ed448.Ed448PublicKey.from_public_bytes(pk[pklen:]).verify(sig[siglen:], m)
    else:
        ed25519.Ed25519PublicKey.from_public_bytes(pk[pklen:]).verify(sig[siglen:], m)

def sign(name, msk, tsk, msg):
    m = mprime(name, msg)
    s1 = msk.sign(m, ("COMPSIG-" + name).encode())
    trad = ALGS[name][4]
    s2 = tsk.sign(m, ec.ECDSA(trad[2])) if trad[0] == "ec" else tsk.sign(m)
    return s1 + s2

name, keypem, pubpem, msgf, sigf, certf, outsig = sys.argv[1:8]
msk, tsk, derived = load(name, keypem)
spki = pem(pubpem, "PUBLIC KEY")
_, s, e, _ = der(spki); _, a0, a1, n = der(spki, s); _, b0, b1, _ = der(spki, n)
assert spki[b0] == 0 and spki[b0 + 1:b1] == derived, "public key mismatch"
print(name, "public key matches seed/ECPrivateKey derivation")
msg = open(msgf, "rb").read()
verify(name, derived, msg, open(sigf, "rb").read())
print(name, "purecrypto signature verified by pyca")
# Certificate self-signature.
c = pem(certf, "CERTIFICATE")
_, s, e, _ = der(c)
t, t0, t1, n = der(c, s); tbs = c[s:t1]
_, _, _, n = der(c, n)
_, v0, v1, _ = der(c, n)
verify(name, derived, tbs, c[v0 + 1:v1])
print(name, "purecrypto certificate signature verified by pyca")
open(outsig, "wb").write(sign(name, msk, tsk, msg))
