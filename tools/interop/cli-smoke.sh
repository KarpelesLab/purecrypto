#!/usr/bin/env bash
# Local interoperability checks using only the CLI, OpenSSL and temporary files.
set -euo pipefail
umask 077
pc=$(realpath "${1:-target/debug/purecrypto}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

for alg in X25519 X448; do
    "$pc" genpkey -algorithm "$alg" -out "$alg.a"
    openssl genpkey -algorithm "$alg" -out "$alg.b"
    for who in a b; do
        "$pc" pkey -in "$alg.$who" -pubout -out "$alg.$who.pub"
        openssl pkey -in "$alg.$who" -pubout -out expected.pub
        cmp "$alg.$who.pub" expected.pub
    done
    "$pc" kex -alg "$alg" -key "$alg.a" -peer "$alg.b.pub" -out "$alg.ab"
    "$pc" kex -alg "$alg" -key "$alg.b" -peer "$alg.a.pub" -out "$alg.ba"
    openssl pkeyutl -derive -inkey "$alg.b" -peerkey "$alg.a.pub" -out expected.bin
    cmp "$alg.ab" "$alg.ba"
    cmp "$alg.ab" expected.bin
    echo "$alg public keys and shared secrets match"
done

# Mixed SANs survive both issuer paths and retain their ASN.1 name forms.
"$pc" ca init -dir ca -cn 'Interop CA'
"$pc" genpkey -algorithm EC -out leaf.pem
"$pc" req -key leaf.pem -subj /CN=leaf.example -san leaf.example,127.0.0.1,::1 -out leaf.csr
openssl req -in leaf.csr -noout -verify
openssl req -in leaf.csr -outform DER -out openssl.csr.der
"$pc" req -in leaf.csr -verify -outform DER -out pure.csr.der
cmp openssl.csr.der pure.csr.der
"$pc" req -in openssl.csr.der -verify -outform PEM -out roundtrip.csr
openssl req -in roundtrip.csr -noout -verify
openssl req -in leaf.csr -pubkey -noout > openssl.csr.pub
"$pc" req -in openssl.csr.der -pubkey -out pure.csr.pub
cmp openssl.csr.pub pure.csr.pub
echo 'CSR DER and public keys match'
"$pc" ca sign-csr -dir ca -in leaf.csr -copy-csr-san -out ca.crt
"$pc" x509 -req -CA ca/root.crt -CAkey ca/root.key -in leaf.csr -copy-csr-san -out x509.crt
for cert in ca.crt x509.crt; do
    openssl verify -CAfile ca/root.crt -verify_hostname leaf.example "$cert"
    openssl verify -CAfile ca/root.crt -verify_ip 127.0.0.1 "$cert"
    openssl verify -CAfile ca/root.crt -verify_ip ::1 "$cert"
    "$pc" verify -CAfile ca/root.crt -verify_hostname leaf.example "$cert"
    "$pc" verify -CAfile ca/root.crt -verify_ip 127.0.0.1 "$cert"
    "$pc" verify -CAfile ca/root.crt -verify_ip ::1 "$cert"
done

# GNU checksum formats, including names that need escaping and the binary flag.
files=('another) = (file)' 'a plain file' $'new\nline' $'windows\\path')
for file in "${files[@]}"; do printf 'message\0bytes' > "$file"; done
for flag in '' -b -z --tag; do
    sha256sum ${flag:+"$flag"} -- "${files[@]}" > GNU
    "$pc" sum sha256 ${flag:+"$flag"} -- "${files[@]}" > pure
    cmp GNU pure
    if [[ $flag == -z ]]; then
        "$pc" sum sha256 -c -z -quiet GNU
    else
        "$pc" sum sha256 -c -quiet GNU
        sha256sum -c --quiet pure
    fi
done
# Recent GNU coreutils supports Base64 and variable-width BLAKE2b.
if cksum --help | grep -- --base64 >/dev/null; then
    cksum -a blake2b -l 256 --base64 -- "${files[@]}" > GNU
    "$pc" sum blake2b-256 -tag -base64 -- "${files[@]}" > pure
    cmp GNU pure
    "$pc" sum blake2b-256 -c -status GNU
    cksum -c --status pure
fi
echo 'GNU checksums match'

# Preserve the exact certificate and SPKI bytes, including the encoding
# used for SHA-256 fingerprints and curl-compatible public-key pins.
openssl x509 -in ca.crt -outform DER -out openssl.der
"$pc" x509 -in ca.crt -outform DER -out pure.der
cmp openssl.der pure.der
"$pc" x509 -in pure.der -outform PEM -out pure.pem
openssl x509 -in pure.pem -outform DER -out roundtrip.der
cmp roundtrip.der openssl.der
openssl x509 -in ca.crt -pubkey -noout | openssl pkey -pubin -outform DER > expected.spki
"$pc" x509 -in pure.der -pubkey -outform DER -out pure.spki
cmp expected.spki pure.spki
fingerprint=$(openssl x509 -in ca.crt -fingerprint -sha256 -noout | cut -d= -f2)
test "$("$pc" x509 -in ca.crt -fingerprint | cut -d= -f2)" = "$fingerprint"
pin=$(openssl dgst -sha256 -binary expected.spki | openssl base64 -A)
test "$("$pc" x509 -in ca.crt -pin)" = "sha256//$pin"
"$pc" x509 -in ca.crt -checkhost leaf.example -checkhost ::1 -checkend 60
echo 'Certificate DER, SPKI, fingerprint and pin match'

# Include both line wrapping and padding across several input chunks.
"$pc" rand 150013 -binary -out bytes
for flag in '' -A; do
    openssl base64 ${flag:+"$flag"} -in bytes > openssl.b64
    "$pc" base64 ${flag:+"$flag"} bytes > pure.b64
    cmp pure.b64 openssl.b64
    "$pc" base64 -d openssl.b64 | cmp bytes -
done
"$pc" hex -upper bytes | "$pc" hex -d | cmp bytes -
"$pc" base64 -url bytes | "$pc" base64 -url -d | cmp bytes -
echo 'OpenSSL Base64, Base64url and hex round trips passed'

digest=$(openssl dgst -sha512 -binary bytes | openssl base64 -A)
test "$("$pc" hash sha512 bytes -base64)" = "$digest"
"$pc" hash sha512 bytes -base64 -verify "$digest"
tag=$(openssl dgst -sha256 -hmac abc -binary bytes | openssl base64 -A)
printf abc > mac.key
test "$("$pc" mac -alg hmac-sha256 -keyfile mac.key bytes -base64)" = "$tag"
"$pc" mac -alg hmac-sha256 -keyfile mac.key bytes -base64 -verify "$tag"
echo 'Base64 digest and tag match OpenSSL'

openssl dgst -sha256 -hmac abc -binary bytes |
    "$pc" mac -alg hmac-sha256 -keyfile mac.key bytes -binary -verify-file -
openssl dgst -shake256 -xoflen 150013 -binary bytes > shake.bin
"$pc" hash shake256 bytes -len 150013 -binary -verify-file shake.bin
openssl base64 -in shake.bin |
    "$pc" hash shake256 bytes -len 150013 -base64 -verify-file -
echo 'Streamed HMAC and SHAKE256 verification matches OpenSSL'
