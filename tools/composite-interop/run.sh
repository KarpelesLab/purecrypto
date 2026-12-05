#!/usr/bin/env bash
# Cross-checks composite ML-DSA (RFC 10073) against an independent
# implementation: pyca/cryptography >= 47 (ML-DSA through OpenSSL 3.5),
# with the composite construction written from the RFC in xcheck.py.
#
# For each combination: purecrypto generates a key, a self-signed CA
# certificate and a signature; xcheck.py derives the public key from the
# private key (ML-DSA seed + ECPrivateKey / EdDSA seed) and compares it,
# verifies the signature and the certificate's self-signature, and signs
# the message itself; purecrypto then verifies that signature.
#
# usage: tools/composite-interop/run.sh [path/to/purecrypto]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bin=${1:-$(cd "$here/../.." && cargo build -q --release --bin purecrypto >&2 && echo "${CARGO_TARGET_DIR:-$here/../../target}/release/purecrypto")}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
printf 'interop test message' > msg
for n in MLDSA65-ECDSA-P384-SHA512 MLDSA87-ECDSA-P384-SHA512 MLDSA87-ECDSA-P521-SHA512 \
         MLDSA87-Ed448-SHAKE256 MLDSA65-Ed25519-SHA512; do
  "$bin" genpkey -algorithm "$n" -out "$n.pem"
  "$bin" pkey -in "$n.pem" -pubout -out "$n.pub"
  "$bin" x509 -new -ca -key "$n.pem" -subj "/CN=xcheck" -out "$n.crt"
  "$bin" pkeyutl sign -inkey "$n.pem" -in msg -out "$n.sig"
  python3 -I "$here/xcheck.py" "$n" "$n.pem" "$n.pub" msg "$n.sig" "$n.crt" "$n.pysig"
  "$bin" pkeyutl verify -inkey "$n.pub" -pubin -sigfile "$n.pysig" -in msg >/dev/null
  echo "$n pyca signature verified by purecrypto"
done
