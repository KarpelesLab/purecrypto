# `purecrypto` command-line reference

The `purecrypto` binary is built by default (`cargo build`, or
`cargo build --features cli`). Its subcommands follow OpenSSL's naming where
one exists. Commands with optional `-in` and `-out` generally default to
stdin and stdout. Some commands require explicit paths, as shown below.
Flags accept one or two leading dashes (`-out` and `--out` are the same).

Run `purecrypto --version` to check the installed version.
`purecrypto help COMMAND` and `purecrypto COMMAND --help` print the
command's options without opening inputs or generating keys. Unknown
options and values attached to boolean flags are errors. A value can be
given as `-out PATH` or `--out=PATH`. Use `--` before a positional
filename that starts with a dash, as in `purecrypto hash sha256 -- -report`.

### Files and arguments

- **New private key files** use mode 0600 on Unix and must not already
  exist. For private output, use `-out PATH` or redirect stdout to a file.
  Specifying `-out -` still refuses a terminal. Keep output paths distinct
  from key inputs and from one another.
- **Secrets on the command line leak** through `/proc/<pid>/cmdline`. Flags
  such as `-key HEX`, `-password STR`, and `-ikm HEX` warn on use; prefer the
  `-keyfile` / `-password-file` forms (`-password-file -` reads stdin).
- **Use `-` for stdin** with `-in`, `-keyfile`, `-aadfile`, `-verify-file`,
  `-sigfile`, `-inkey`, `-peer`, `-ct`, `-CAfile`, `-CA`, `-CAkey`,
  `-password-file`, `-template-file`, `ca issue -pubkey`, and the positional
  file of `hash` / `mac`. Stateful signing requires a writable key file.
  Only one input can use stdin per invocation. This includes an implicit
  stdin default when `-in` is omitted.
  Files holding private keys are checked for group/other-readable permissions
  and warned about; public inputs (AAD, peer public keys, certificates) are
  not.
- **Certificate bundles** for TLS, DTLS and QUIC (`-cert` and `-CAfile`)
  and `pkcs12 -export` (`-in` and `-certfile`) accept one DER certificate or
  one or more PEM `CERTIFICATE` blocks. Keep identity chains leaf first.
  Empty inputs and unfinished or nested certificate blocks cause an error.
- **Positional arguments beyond what a subcommand takes are refused** with
  `unexpected argument(s): ...` rather than silently ignored. The same goes
  for an option that belongs to another `ca` subcommand or `x509` mode, such
  as `ca sign-csr -cn` (use `-subj`) or `x509 -new -CA`.
- **Strings read out of a certificate, CSR, CRL, PKCS#12 file, certificate
  template or the peer are printed terminal-safe**: control characters, bidirectional overrides
  and other non-printables appear as escapes (`\u{1b}`, `\r`) and a backslash
  as `\\`, so inspecting a hostile file cannot drive the terminal or forge
  output lines. Inside a name, the characters that separate attributes
  (`, + " < > ; =`) carry a backslash, as in RFC 4514: `CN=a\, O\=b` is one
  commonName, and `CN=a, O=b` is two attributes. The `subject` field of
  `issued.jsonl` uses the same form.
- **A flag's value is only ever a value.** The token after a value-taking
  flag is taken verbatim, even when it looks like a flag, and is never also
  read as one: `ca issue ... -cn -ca` issues a leaf whose commonName is the
  literal string `-ca` (it does not turn on `-ca`), and
  `s_client -servername -insecure` sends the SNI `-insecure` and still
  verifies the certificate. A script may therefore pass untrusted text as a
  flag's value (`-cn "$name"`). The attached form `-flag=VALUE` is accepted
  for every value-taking flag, and a bare `--` ends the options: everything
  after it is positional.

## Contents

- [`base64` and `hex`](#base64-and-hex)
- [`hash` / `dgst`](#hash--dgst)
- [`sum`](#sum)
- [`mac`](#mac)
- [`kdf`](#kdf)
- [`enc`](#enc)
- [`rand`](#rand)
- [`genpkey`](#genpkey)
- [`pkey`](#pkey)
- [`pkcs12`](#pkcs12)
- [`pkeyutl`](#pkeyutl)
- [`kem`](#kem)
- [`kex`](#kex)
- [`req`](#req)
- [`x509`](#x509)
- [`verify`](#verify)
- [`ca`](#ca)
- [`crl`](#crl)
- [`s_client` / `s_server`](#s_client--s_server)
- [Encrypted Client Hello: `generate-ech`, `-ech-*`](#encrypted-client-hello-generate-ech--ech-)
- [DTLS: `s_dtls_client` / `s_dtls_server`](#dtls-s_dtls_client--s_dtls_server)
- [QUIC: `q_client` / `q_server`](#quic-q_client--q_server)
- [Cookbook](#cookbook)

## `base64` and `hex`

```sh
purecrypto base64 -in archive.bin -out archive.b64
purecrypto base64 -d archive.b64 -out restored.bin
printf abc | purecrypto base64 -url
purecrypto hash sha256 archive.bin -binary | purecrypto base64 -A
purecrypto hex -upper archive.bin -out archive.hex
printf '61 62 63' | purecrypto hex -d
```

Both commands encode by default (`-e`) and decode with `-d`. They stream
one file or stdin in bounded memory. Omit the input path or use `-` for
stdin. `-out FILE` creates a new file (mode 0600 on Unix) and refuses to
overwrite an existing destination. A read, conversion or write error
returns a nonzero status and the command tries to remove the partial file.
A pipeline can receive an output prefix before a late error, so check
the exit status before using the result.

- `base64` uses the standard padded alphabet and wraps at 64 columns like
  OpenSSL. `-A` emits a single line without a final newline. `-url` uses
  unpadded Base64url and implies `-A`.
- `hex` emits lowercase hex followed by a newline. `-upper` selects
  uppercase and `-A` omits the newline.
- Decoding ignores ASCII whitespace. Hex needs an even number of digits.
  Base64 checks the alphabet, padding and unused trailing bits. Use
  `-url -d` for unpadded Base64url.

## `hash` / `dgst`

```sh
purecrypto hash -list                         # names and digest sizes for this build
purecrypto hash sha256 file.txt
printf abc | purecrypto hash sha3-256
purecrypto hash sha256,sha3-512,blake3 file.txt
purecrypto hash sha256 file.txt -verify "$expected"
purecrypto hash sha256 file.txt -base64
purecrypto hash sha256 file.txt -base64url -verify "$expected_url"
purecrypto hash shake256 file.txt -len 64 -binary -out digest.bin
purecrypto hash shake256 file.txt -len 64 -binary -verify-file digest.bin
openssl dgst -sha256 -binary file.txt | purecrypto hash sha256 file.txt -binary -verify-file -
purecrypto hash k12 file.txt -custom 617070 -len 32
```

`hash` and its alias `dgst` stream a file or stdin in a single pass.
Output defaults to a line of lowercase hexadecimal. Choose one of
`-base64` (standard alphabet with padding), `-base64url` (URL-safe,
unpadded) or `-binary` (raw bytes). Text formats use a single line with a
trailing newline. Use `-out PATH` to write to a separate file. The CLI
refuses to overwrite the input with its digest. Input, XOF output and
`rand` output use bounded buffers regardless of message or output size.

Pass a comma-separated list of fixed-size algorithms from `HashAlgorithm`
to read the input once and print one line per digest, in the requested order.
Each line has the canonical name, two spaces and the encoded digest. Duplicate
algorithms, including alternate spellings of the same digest, are errors.
Multi-digest output supports `-out` and uses the default 32 bytes for BLAKE3.

For a single digest, `-verify DIGEST` checks an inline text value.
`-verify-file PATH` streams the expected digest from a file or stdin
(`-`). It accepts raw bytes with `-binary`. Text files use the selected
encoding and may contain ASCII whitespace, including a final newline.
Pass the same format, length and customization used for generation.
Verification requires an exact, nonempty result and excludes `-out`.
It prints `OK` on success and exits nonzero on mismatch.

`hash -list` includes the fixed-size digests in this build's
[`HashAlgorithm` registry](../src/hash/algorithm.rs), plus Ascon-Hash256
and the extendable-output functions below. Names are case-insensitive.
Aliases such as `sha-256` and `sha512/256` also work.

| Algorithm | Output in bytes | Customization |
| --- | --- | --- |
| `shake128`, `shake256` | `-len N` required | None |
| `cshake128`, `cshake256` | `-len N` required | `-custom HEX`, empty function name |
| `turboshake128`, `turboshake256` | `-len N` required | Domain byte 0x1f |
| `ascon-xof128`, `ascon-cxof128` | `-len N` required | CXOF only, up to 256 bytes via `-custom HEX` |
| `k12`, `m14` | 32 and 64 respectively, or `-len N` | `-custom HEX` |
| `blake3` | 32 or `-len N` | None |

XOF outputs are limited to 1 GiB per invocation. A customization value
is a hex encoding of bytes, for example `617070` for the text `app`.

## `sum`

```sh
purecrypto sum sha256 app.tar.gz notes.txt -out SHA256SUMS
purecrypto sum sha256 -check SHA256SUMS
sha256sum -c SHA256SUMS
purecrypto sum sha256 -tag app.tar.gz notes.txt -out tagged.txt
purecrypto sum sha256 -check -status -ignore-missing tagged.txt
purecrypto sum blake2b-256 -tag -base64 app.tar.gz | purecrypto sum blake2b-256 -c
sha256sum app.tar.gz notes.txt | purecrypto sum sha256 -c -quiet
purecrypto sum blake3 -zero -- -report "file with spaces" > BLAKE3SUMS
purecrypto sum blake3 -check -zero BLAKE3SUMS
```

`sum ALGORITHM [FILE ...]` streams each file through one reusable buffer
and writes GNU untagged checksums by default. Choose a fixed-size digest from
[`HashAlgorithm`](../src/hash/algorithm.rs). The default separator is two
spaces. `-binary` (`-b`) uses a space and `*` instead. Both hash the original
bytes. For BSD-style records like `SHA256 (notes.txt) = …`, use `-tag`
instead of `-binary`. Use `-base64` with either format for standard padded
Base64 digests. Newlines, carriage returns and backslashes in filenames are escaped.
Use `-zero` (`-z`) on both commands for NUL-separated records with literal
filenames. Filenames must be UTF-8.

`-check` (`-c`) accepts one checksum file. It recognizes tagged and untagged
records and detects hexadecimal or Base64 digests. Tags must match the
requested algorithm. Paths resolve from the current working directory.
A mismatch, read error, malformed record or empty list causes a nonzero exit.

- `-quiet` hides matches.
- `-status` suppresses results and the failure summary. Input and format
  errors still produce diagnostics. Use either `-quiet` or `-status`.
- `-ignore-missing` skips missing files. At least one file must be checked.
  Other read errors still fail the check.

Blank lines and lines starting with `#` are skipped. Each record can be up
to 1 MiB. Use a trusted list, since it names the files the command opens.
Checksums alone do not authenticate a download.

With no path, generation reads the message from stdin and checking reads
the checksum file from stdin. An explicit `-` also means stdin. A record
naming `-` can check piped data when the list itself comes from a file.

## `mac`

```sh
purecrypto mac -list
purecrypto mac -alg hmac-sha256 -keyfile k.bin -in msg.txt
purecrypto mac -alg cmac -keyfile aes.key -in msg.txt
purecrypto mac -alg gmac -keyfile aes.key -nonce HEX -in msg.txt
purecrypto mac -alg kmac128 -keyfile k.bin -custom 617070 -len 32 -in msg.txt
purecrypto mac -alg blake2s-mac -keyfile k.bin -len 32 -in msg.txt
purecrypto mac -alg hmac-sha256 -keyfile k.bin -in msg.txt -verify "$tag"
purecrypto mac -alg hmac-sha256 -keyfile k.bin -in msg.txt -binary -verify-file tag.bin
```

`mac` streams the message from `-in FILE`, a positional file, or stdin.
The key file contains raw bytes. `-out` may not refer to the message or
key file. `-key HEX` emits a warning because the command line can expose
secrets. Output defaults to hex and accepts the same `-base64`, `-base64url`
and `-binary` flags as [`hash`](#hash--dgst). Use the same format when
verifying. Choose `-verify TAG` for inline text or `-verify-file PATH`
for a text or binary file. Verification compares the entire configured tag, prints
`OK` on success and exits nonzero on mismatch. Supply the same `-len`
when verifying as when generating a variable-length tag.

- HMAC accepts each fixed digest in `HashAlgorithm` with or without the
  `hmac-` prefix. This excludes Ascon-Hash256 and the XOFs. The
  `hmac-blake3` form uses the 32-byte digest.
- AES-CMAC and AES-GMAC accept 16- or 32-byte keys. GMAC also requires
  a 12-byte nonce in hex. Use a fresh nonce for each message under a key.
- `kmac128` and `kmac256` default to 32 and 64 bytes. The CLI accepts
  `-len` from 16 through 65536 bytes and optional `-custom HEX`.
- `blake2b-mac` and `blake2s-mac` select native keyed BLAKE2. The key must
  contain 1–64 or 1–32 bytes respectively. Output defaults to 64 or 32
  bytes and can be shortened to at least 16 bytes with `-len`.

## `kdf`

```text
purecrypto kdf hkdf    -hash sha256|sha384|sha512 -ikm HEX|-ikmfile FILE [-salt HEX] [-info HEX] -len N
purecrypto kdf pbkdf2  -hash sha256|sha384|sha512 -password STR|-password-file FILE -salt HEX -iter N -len N
purecrypto kdf scrypt  -password STR|-password-file FILE -salt HEX -n N -r R -p P -len N
purecrypto kdf argon2  -variant 2i|2d|2id -password STR|-password-file FILE -salt HEX -t-cost N -m-cost N [-p P] -len N
purecrypto kdf kbkdf   -mode counter|feedback -prf hmac-sha256|hmac-sha384|hmac-sha512|cmac-aes128|cmac-aes256
                       -ki HEX|-kifile FILE [-label HEX] [-context HEX] [-iv HEX] -len N
```

Output defaults to hex. Choose `-base64`, `-base64url` or `-binary` for
other encodings. The output is key material in every format. `-out FILE`
requires a new file (mode 0600 on Unix). Redirect raw bytes to a file or
pipe. Only text output is allowed on a terminal.

## `enc`

AEAD encryption and AES key wrap.

```sh
purecrypto enc -alg AES-256-GCM -keyfile k.bin -nonce HEX [-aad HEX|-aadfile F] -in plain -out ct
purecrypto enc -alg AES-256-GCM -keyfile k.bin -nonce HEX -d -in ct -out plain
purecrypto enc -alg AES-256-KW  -keyfile kek.bin -in key.bin -out wrapped
```

Algorithms: `AES-128-GCM`, `AES-256-GCM`, `CHACHA20-POLY1305`,
`XCHACHA20-POLY1305`, `AES-128-CCM`, `AES-256-CCM`, `AES-128-CCM8`,
`AES-256-CCM8`, `AES-128-GCM-SIV`, `AES-256-GCM-SIV`, `AES-128-SIV`,
`AES-256-SIV`, `AEGIS-128L`, `AEGIS-256`, `ASCON-AEAD128`, `AES-128-KW`,
`AES-256-KW`, `AES-128-KWP`, `AES-256-KWP`. On a tag failure nothing is
written.

Decrypted output (`-d`) is treated as a secret, like an unwrapped key: an
`-out` file is created with mode `0600` and never overwrites an existing
file, and raw plaintext is refused on a terminal (redirect stdout or use `-out`).

`-out` may not name the `-keyfile` or the `-aadfile`, directly or through a
link: the command is refused before it reads anything.

`-aad` / `-aadfile` are authenticated by every AEAD above. AES key wrap
(`-KW` / `-KWP`) has no associated-data input, so the flags are refused
there rather than ignored.

`AES-128-SIV` / `AES-256-SIV` (RFC 5297) take the associated data and the
nonce as the S2V header vector `[aad, nonce]`, or `[nonce]` alone when there
is no AAD; the output is `V ‖ ciphertext`.

> **Compatibility.** Releases up to 0.10.4 parsed `-aad` / `-aadfile` for the
> AES-SIV modes and then left them out, so those ciphertexts were **not**
> bound to the AAD they were encrypted with. They still decrypt, but only
> *without* `-aad` / `-aadfile` (passing the original AAD now fails the tag
> check); re-encrypt them to get the binding. AES-SIV ciphertexts made
> without AAD are unaffected.

## `rand`

```sh
purecrypto rand 32              # 32 random bytes as hex
purecrypto rand 16 --binary     # raw bytes to stdout
purecrypto rand 32 -base64url   # 32 random bytes as an unpadded token
purecrypto rand 32 -base64      # standard padded Base64
purecrypto rand 32 -binary -out seed.bin
```

The count specifies bytes before encoding. Text output ends with a newline.
`-out` requires a new file (mode 0600 on Unix).

## `genpkey`

```sh
# Classical
purecrypto genpkey -algorithm RSA -bits 2048   -out rsa.pem    # even sizes from 2048 through 65536
purecrypto genpkey -algorithm EC  -curve P-384 -out ec.pem     # or P-521; P-256, secp256k1 for interop
purecrypto genpkey -algorithm SM2              -out sm2.pem
purecrypto genpkey -algorithm X25519           -out x.pem       # or X448
purecrypto genpkey -algorithm ED448            -out ed.pem     # or ED25519 for interop

# Post-quantum signatures (FIPS 204 / FIPS 205)
purecrypto genpkey -algorithm ML-DSA-65               -out mldsa65.pem   # 44, 65, 87
purecrypto genpkey -algorithm SLH-DSA-SHA2-128f       -out slh128f.pem   # all 12 sets

# Composite ML-DSA (RFC 10073): ML-DSA + a classical key, both must verify
purecrypto genpkey -algorithm MLDSA65-ECDSA-P384      -out comp.pem      # see the list below

# Post-quantum KEM (FIPS 203)
purecrypto genpkey -algorithm ML-KEM-768              -out mlkem768.pem  # 512, 768, 1024

# Stateful hash-based signatures (SP 800-208)
purecrypto genpkey -algorithm LMS-SHA256-H10-W4       -out lms.key
purecrypto genpkey -algorithm HSS-L2-SHA256-H10-W4    -out hss.key
purecrypto genpkey -algorithm XMSS-SHA2_10_256        -out xmss.key
purecrypto genpkey -algorithm XMSSMT-SHA2_20/2_256    -out xmssmt.key
```

RSA defaults to 2048 bits. For compatibility with older systems,
`--allow-weak` permits even sizes from 512 through 2046 bits.

The full SLH-DSA matrix is `SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f}`.

For a new key, prefer ML-DSA (signatures) and ML-KEM (key exchange). If it
has to be a classical curve, use P-384, P-521 or Ed448. The 256-bit curves
(P-256, secp256k1, Ed25519) are for interoperating with systems that
already use them: 2026's quantum resource estimates put them within reach
of a machine far smaller than previously thought (see
[recommended-usage](recommended-usage.md#256-bit-elliptic-curves-are-compatibility-only)).
`-algorithm EC` without `-curve` gives P-384 (P-256 in 0.10.7 and
earlier); pass `-curve P-256` explicitly for a peer that needs it.

Composite ML-DSA keys take the RFC 10073 name, in any case, with or without
the `id-` prefix and the hash suffix: `MLDSA65-ECDSA-P384` (recommended),
`MLDSA87-ECDSA-P384`, `MLDSA87-ECDSA-P521`, `MLDSA87-Ed448`,
`MLDSA65-Ed25519`, `MLDSA65-ECDSA-P256`, `MLDSA65-ECDSA-brainpoolP256r1`,
`MLDSA87-ECDSA-brainpoolP384r1`, `MLDSA44-Ed25519`, `MLDSA44-ECDSA-P256`.
They work wherever a signing key does outside TLS: `x509`, `req`, `ca`,
`crl`, `pkey` and `pkeyutl sign` / `verify`. A TLS server or client cannot
use one as its own certificate key yet (TLS has no code point for it), but a
composite CA can issue the certificates it uses.
Never use P-256 for a CA key: from 15 March 2027 Chrome refuses any chain
to a Chrome Root Store root that contains a P-256 CA certificate.

Output format:

- RSA: `-----BEGIN RSA PRIVATE KEY-----` (PKCS#1)
- EC / SM2: `-----BEGIN EC PRIVATE KEY-----` (SEC1)
- LMS / HSS / XMSS / XMSS^MT: the raw binary state serialization (not
  PEM — it carries the live one-time-key index and is rewritten by
  `pkeyutl sign`; `pkey -in` does not read it). LMS/HSS files use the
  library's *cached* form (`to_bytes_with_cache`), which also carries the
  signer's Merkle node cache: every `pkeyutl sign` is a fresh process, and
  without it each one would first re-derive the whole tree — a full key
  generation per signature (about 2 s for `H15`, 40 s for `H20`, hours for
  `H25`). The price is the file size: roughly 2 KiB for `H5`, 64 KiB for
  `H10` and 2 MiB for `H15` and above, per HSS level, rewritten on every
  signature. The plain form written by older releases still loads (the
  first signature after it pays the rebuild once, and rewrites the file in
  the cached form).
- Everything else: `-----BEGIN PRIVATE KEY-----` (PKCS#8, algorithm
  identified by the embedded OID)

> **PKCS#8 interop.** Private keys use the LAMPS PQC encodings and are
> interoperable with OpenSSL 3.5 in both directions. ML-DSA and ML-KEM emit
> the `SEQUENCE { seed, expandedKey }` CHOICE form, byte-for-byte identical to
> OpenSSL 3.5's default `seed-priv` output; the parser also accepts the
> `seed`, `expandedKey`, and legacy raw-expanded forms. SLH-DSA uses the bare
> `OCTET STRING` form. Public-key SPKI is interoperable for every scheme.

> **Stateful keys.** LMS/HSS and XMSS keys advance an index on every
> signature. `pkeyutl sign` requires `-inkey FILE` for these keys. It locks
> and updates the file before releasing the signature. It rejects `-inkey -`
> and an output path that points to the key. Never copy a stateful key file.
> LMS/HSS key files written by this release are not readable by releases
> that predate the cached form.

## `pkey`

```sh
purecrypto pkey -in key.pem -text     # describe the key
purecrypto pkey -in key.pem -pubout   # emit the SPKI public-key PEM
purecrypto pkey < key.pem             # re-emit the private key (round-trip)
purecrypto pkey -in ec.pem -pkcs8 -out ec.pk8.pem  # convert a SEC1 key
purecrypto pkey -rawin X25519 -in scalar.bin -out private.pem
purecrypto pkey -in private.pem -pubout -rawout -out public.bin
```

`pkey` auto-detects RSA PKCS#1, EC SEC1 and the supported PKCS#8 PEM
types. Use `-pkcs8` to convert traditional RSA or EC private keys to
unencrypted PKCS#8 PEM. For X25519 and X448, `-rawin ALGORITHM` reads a
binary or hex private scalar. `-rawout` writes binary bytes, private by
default or public with `-pubout`.
`req`, `x509`, `ca`, `s_server` and `s_client -key` load ML-DSA-44/65/87
PKCS#8 keys as well as RSA, EC, Ed25519 and Ed448 ones.

## `pkcs12`

```sh
# Bundle a key with its certificate chain (PKCS#12 / PFX, RFC 7292): what the
# platform TLS stacks import an identity from.
purecrypto pkcs12 -export -inkey server.key -in server.crt -certfile ca.crt \
                  -name "my server" -passout pass:secret -out server.p12
purecrypto pkcs12 -in server.p12 -passin pass:secret -info     # what is inside
purecrypto pkcs12 -in server.p12 -passin pass:secret -nokeys   # the certificates, PEM
purecrypto pkcs12 -in server.p12 -passin pass:secret -out id.pem   # key + certs, PEM
```

`-export` takes the key in any form the other subcommands read (PKCS#8,
PKCS#1 or SEC1 PEM) and every `CERTIFICATE` block of `-in` (the leaf first)
and `-certfile`; it refuses a key that does not match the leaf. The archive
is the same shape `openssl pkcs12 -export` writes by default — PBES2 with
PBKDF2-SHA256 and AES-256-CBC around the key, a SHA-256 MAC over the whole —
and imports into macOS's Security framework and OpenSSL 3. Passwords come
from `pass:STRING`, `env:VARIABLE` or `file:PATH` (first line); `pass:`
puts the password on the command line, visible to every local user, so the
tool warns and the other two forms are preferred. Output holding a private key
is written `0600`, never over an existing file.

Import also supports legacy 3DES/SHA-1 archives. Depending on the OpenSSL
build, `openssl pkcs12 -export -legacy` can use 3DES for the key and RC2-40
for the certificates. Reading RC2 archives requires a build with
`cargo build --release --features legacy-ciphers`. Without it, import
reports `UnsupportedAlgorithm` for RC2.

## `pkeyutl`

```text
purecrypto pkeyutl encrypt -inkey FILE [-pubin] [-pkeyopt OPT] [-in FILE] [-out FILE]
purecrypto pkeyutl decrypt -inkey FILE          [-pkeyopt OPT] [-in FILE] [-out FILE]
purecrypto pkeyutl sign    -inkey FILE          [-pkeyopt OPT] [-id STR] -in FILE -out FILE
purecrypto pkeyutl verify  -inkey FILE [-pubin] [-pkeyopt OPT] [-id STR] -sigfile FILE -in FILE
```

For `encrypt` and `verify`, `-pubin` requires a `PUBLIC KEY` (SPKI) PEM.
Without it, both commands also accept a supported private key and derive
its public half. Pass `-inkey -` to read a key from stdin, except when
[signing with a stateful key](#genpkey). Use a separate file for the message
when piping the key.

Repeat `-pkeyopt NAME:VALUE` for different options. Duplicate, unknown and
incompatible options are errors.

| Operation | Options and defaults |
| --- | --- |
| RSA sign or verify | `rsa_padding_mode:pkcs1` (default) or `rsa_padding_mode:pss`. The default digest is SHA-256. |
| ECDSA sign or verify | The default digest is SHA-384 for P-384, SHA-512 for P-521 and SHA-256 for P-256 and secp256k1. |
| RSA or ECDSA sign or verify | Override the digest on both commands with `digest:sha224`, `digest:sha256`, `digest:sha384`, `digest:sha512` or `digest:sha1`. PSS rejects SHA-1. |
| RSA encrypt or decrypt | `rsa_padding_mode:pkcs1` (default) or `rsa_padding_mode:oaep`. Only OAEP accepts `rsa_oaep_md:NAME` (default SHA-256) and `rsa_oaep_label:HEX` (default empty). |

SM2 uses SM2-DSA for signatures and SM2-PKE for encryption. Use `-id STR`
with SM2 sign and verify to override the default signer identity.
Ed25519/Ed448, ML-DSA, SLH-DSA, LMS/HSS and XMSS use their built-in parameters.

RSA encryption defaults to `rsa_padding_mode:pkcs1`, which prints a warning;
prefer `oaep`. PKCS#1 v1.5 decryption uses implicit rejection (RFC 8017
§7.2.2): a corrupt ciphertext, or one encrypted to a different key, does
**not** produce an error — it produces a deterministic pseudo-random
plaintext, so no padding oracle is exposed. The command therefore cannot tell
you a PKCS#1 decrypt went wrong; validate the recovered plaintext yourself.
Every other decrypt failure prints the single fixed string `decrypt failed`.

## `kem`

`keygen` writes a PKCS#8 private key and an SPKI public key in PEM format.
Each pair of outputs must use distinct destinations. Only one may use stdout.

```sh
purecrypto kem keygen -alg ML-KEM-768 -out-secret dk.bin -out-public ek.bin
purecrypto kem encaps -peer ek.bin -out-ct ct.bin -out-ss ss_a.bin
purecrypto kem decaps -key dk.bin -ct ct.bin -out-ss ss_b.bin
cmp ss_a.bin ss_b.bin
```

## `kex`

Generate two X25519 key pairs, exchange the public keys, and check that
both parties derive the same shared secret. Run in a fresh directory.
Substitute `X448` for `X25519` throughout to use X448.

```sh
purecrypto genpkey -algorithm X25519 -out alice.pem
purecrypto genpkey -algorithm X25519 -out bob.pem
purecrypto pkey -in alice.pem -pubout -out alice.pub
purecrypto pkey -in bob.pem -pubout -out bob.pub
purecrypto kex -alg X25519 -key alice.pem -peer bob.pub -out alice.bin
purecrypto kex -alg X25519 -key bob.pem -peer alice.pub -out bob.bin
cmp alice.bin bob.bin
```

`X25519` and `X448` accept a PKCS#8 private key and SPKI public key
in PEM format. Either input can also be raw bytes or hex (32 bytes
for X25519 and 56 for X448). `ECDH-P256`, `ECDH-P384`, `ECDH-P521`
and `ECDH-SECP256K1` take a SEC1 or PKCS#8 private key and an SPKI
public key on the same curve, all in PEM.

`-out FILE` writes the raw shared secret. An application must authenticate
the peer and use its protocol's key derivation step before using that
secret as key material.

## `req`

```sh
purecrypto req -key leaf.pem -subj "/CN=leaf.example/O=Acme" \
               -addext "subjectAltName=DNS:leaf.example,DNS:www.leaf.example" \
               -out leaf.csr
purecrypto req -in leaf.csr -verify       # check the CSR self-signature
purecrypto req -in leaf.csr -verify -text -out request.txt
purecrypto req -in leaf.csr -verify -outform DER -out request.der
purecrypto req -in request.der -pubkey -out request.pub
```

Read a PEM or DER request from a file or `-in -`. Use `-inform PEM|DER`
to require a specific encoding. `-outform PEM|DER` selects the encoding
when creating or converting a request. `-pubkey` exports the original
SubjectPublicKeyInfo in PEM by default. Use `-outform DER` for raw bytes.

With no output options, `-in` prints a summary. `-noout` suppresses that
default. `-verify` checks the self-signature before writing anything.
It prints confirmation in report mode and leaves encoded output free of
diagnostics. A successful check does not validate ownership of the names
requested in the CSR. Both `ca sign-csr` and `x509 -req` accept DER and
PEM requests and apply the same issuance policy to both encodings.

`-template tls-server` (or `-template-file x.toml`) applies a built-in or
custom extension template; see `ca list-templates`.

## `x509`

```sh
# Build a self-signed CA cert
purecrypto x509 -new -ca -days 3650 -key ca.pem -subj "/CN=Internal CA" -out ca.crt

# Issue a leaf certificate from a CSR. A CSR's requested subjectAltName is
# NOT certified by default (it is the requester's claim); name the SANs with
# -san, or pass -copy-csr-san to take the request's list as-is.
purecrypto x509 -req -in leaf.csr -CA ca.crt -CAkey ca.pem \
                -san leaf.example,www.leaf.example -out leaf.crt

# Replace the request's whole subject with one you chose, rather than
# certifying the name the requester asked for.
purecrypto x509 -req -in leaf.csr -CA ca.crt -CAkey ca.pem \
                -subj "/CN=Leaf, Inc." -san leaf.example -out leaf.crt

# Inspect a certificate and select individual fields
purecrypto x509 -in leaf.crt -text -ext
purecrypto x509 -in leaf.crt -subject -issuer -serial -dates -fingerprint

# Convert a certificate or export its public key
purecrypto x509 -in leaf.crt -outform DER -out leaf.der
purecrypto x509 -inform DER -in leaf.der -outform PEM -out leaf.pem
purecrypto x509 -in leaf.crt -pubkey -out public.pem
purecrypto x509 -in leaf.der -pin

# Check the reference name and whether the certificate expires within a week
purecrypto x509 -in leaf.crt -checkhost leaf.example -checkend 604800
```

Inspection accepts PEM or DER automatically. Use `-inform PEM|DER` to
require a specific encoding. Without an output option, the command shows
a text summary. `-text` includes the summary alongside selected fields and
`-ext` also decodes extensions. `-noout` suppresses the default summary.
`-out PATH` works for reports and conversions. `-outform PEM|DER` writes
the certificate in the chosen encoding and also works with `-new` and
`-req`. With `-req`, `-inform` selects the CSR encoding. The CA certificate
can be in DER or PEM regardless of the CSR encoding.

- `-serial` prints the unsigned serial in uppercase hex. `-dates` prints
  the two original ASN.1 timestamps.
- `-fingerprint` prints the SHA-256 digest of the certificate DER in
  colon-separated hex. `-pin` prints `sha256//` and the Base64-encoded
  SHA-256 digest of the original SubjectPublicKeyInfo (SPKI).
- `-pubkey` emits the original SPKI in PEM by default or raw DER with
  `-outform DER`. Key and certificate exports are separate from reports.
- Each `-checkhost NAME` uses the TLS name matcher. IP addresses must match
  an IP SAN. A DNS name can match the common name only when the certificate
  has no SAN extension.
- `-checkend N` requires expiration to be more than N seconds away. With
  checks enabled, a failed check exits 1. An unreadable certificate or
  invalid interval exits 2. All requested checks must pass for exit 0.

The name and expiration checks do **not** verify the signature, trust
chain, revocation status, key usage or start of validity. To verify a
TLS chain, use [`verify`](#verify).

`-CA` must be a CA certificate (basicConstraints CA:TRUE and, when keyUsage
is present, keyCertSign) and `-CAkey` must be its key; a mismatched key is
always an error, and `-force` signs under a non-CA certificate anyway. `-ca`
on `-req` emits a pathLen:0 sub-CA. Serial numbers are drawn from the OS
CSPRNG for every certificate. A CA certificate that has expired or is not
valid yet still signs, with a warning, and so does one that expires before
the certificate it signs (shorten `-days` to avoid that).

### Subject and SAN vetting on `-req`

`req`, `x509` and `ca` accept comma-separated DNS names, IPv4 and IPv6
addresses, `email:` addresses and `URI:` values. For example,
`-san leaf.example,192.0.2.1,::1,email:me@example.com,URI:https://leaf.example/`
requests five distinct names. The `DNS:` and `IP:` prefixes are optional.
Bare IP literals are encoded as IP addresses. `DNS:` explicitly selects
the DNS form even if the value resembles an IPv4 address. A TLS client
checking an IP address requires a matching IP entry.

Both `x509 -req` and `ca sign-csr` preserve name types when copying.
They also accept directory names that the X.509 builder can reproduce
exactly. If a requested name cannot be represented, copying fails. Use
`-san` to supply an approved list instead. Explicit names take precedence
even when `-copy-csr-san` is present.

| Flag | Effect |
| --- | --- |
| `-san a,b` | Certify exactly these SANs — the operator's list, not the request's. |
| `-copy-csr-san` | Take the CSR's requested SAN list as-is (each copied entry is named in a stderr warning). |
| `-subj "/CN=..."` | Replace the request's **whole** subject with this one. |
| `-allow-cn-hostname` | Escape hatch: certify a host-like CSR commonName with no vetted DNS SAN anyway. |

A leaf with **no** vetted DNS subjectAltName whose CSR commonName looks like
a DNS name, a wildcard, or an IP literal is **refused**. purecrypto's own
verifier falls back to the commonName only when a certificate carries no SAN
at all, but other relying parties (OpenSSL up to 3.x, and RFC 6125 §6.4.4)
do so whenever the SAN lists no *DNS* name. Adding only IP, `email:` or
`URI:` names is therefore not enough: the certificate would still be accepted
for a host name the requester picked. Supply your own DNS names with `-san`,
accept the request's with `-copy-csr-san`, replace the subject with
`-subj /CN=...`, or override the check with `-allow-cn-hostname`. A
commonName that spells one of the certified IP addresses is accepted.

An `emailAddress` in the request's subject is the same kind of claim. It is
left out of a leaf, with a note on stderr, unless the certificate carries an
`email:` SAN or the subject comes from `-subj`.

"Looks like a host name" means the commonName consists only of letters,
digits, `-` and `_` (dot-separated labels, optionally a leading `*.` and a
trailing dot) or is an IP literal. A **single** label such as `vault`,
`intranet` or `wpad` counts: the commonName fallback matches dotless
intranet names too. Names with spaces or punctuation (`John Smith`,
`Example Corp Root CA`) are not affected.

## `verify`

Verify a TLS certificate chain locally, without opening a connection.
Specify exactly one trust source. `-CAfile` trusts only the certificates
in that file. `-embedded-roots` uses the compiled root bundle and its
blocklist.

```sh
purecrypto verify -CAfile ca.crt -verify_hostname leaf.example leaf.crt
purecrypto verify -CAfile ca.crt -untrusted intermediate.pem -verify_ip ::1 leaf.der
purecrypto verify -embedded-roots -verify_hostname www.example.org chain.pem
purecrypto verify -CAfile ca.crt -purpose sslclient client.pem
```

Supply the leaf first, followed by its issuing intermediates in order.
Each input accepts one DER certificate or a PEM bundle. Each
`-untrusted FILE` appends intermediates to the chain in command-line
order without trusting them as roots. Use `-` for one stdin input.
Verification stops at the first matching anchor. There is no network
lookup, path reordering or revocation check.

The default `-purpose sslserver` requires a reference name or address.
Use `-verify_hostname NAME` for a DNS name and `-verify_ip ADDRESS` for
an IP literal. For mutual TLS, `-purpose sslclient` checks client key
usage without a hostname. Applications must separately authorize the
client identity and check possession of its private key.

The verifier applies the TLS engine's modern signature policy, to the
leaf's own key as well as to the chain signatures, and checks the path at
the current time. Use `-attime UNIX_SECONDS` for a specific
time. This accepts nonnegative seconds through the end of year 9999.
Exit 0 prints `FILE: OK`. Exit 1 indicates verification failed. Exit 2
indicates invalid arguments or an input or output error.

The Rust equivalents are `tls::RootCertStore::verify_server_chain` and
`verify_client_chain`. They take a slice of parsed certificates and an
explicit `x509::Time`, so both work on `no_std` targets with TLS support.

## `ca`

A small development CA that keeps its state in a directory.

`ca init` makes an ECDSA P-384 root by default (P-256 in 0.10.7 and earlier).
`-algorithm RSA` / `ED448` pick another classical key, and
`-algorithm MLDSA65-ECDSA-P384` (any composite name `genpkey` accepts)
makes a composite ML-DSA root. `-curve P-256` still works, but goes against
the [recommended usage](recommended-usage.md#256-bit-elliptic-curves-are-compatibility-only);
Chrome's 15 March 2027 block on P-256 CA keys covers only chains to Chrome
Root Store roots, so it would not block a private CA like this one.

```text
purecrypto ca init     -dir DIR [-cn NAME] [-algorithm EC|RSA|ED25519|ED448|MLDSA65-ECDSA-P384|...] [-curve P-384] [-days N]
purecrypto ca issue    -dir DIR -pubkey leaf.pub -cn NAME [-sans a,b] [-days N] [-out cert.pem] [-ca] [-template NAME] [-template-file PATH] [-force]
purecrypto ca sign-csr -dir DIR -in csr.pem [-out cert.pem] [-days N] [-ca] [-san a,b] [-copy-csr-san] [-subj /CN=...] [-allow-cn-hostname] [-template NAME] [-template-file PATH] [-force]
purecrypto ca revoke   -dir DIR -serial N|0xN [-reason key-compromise|superseded|...] [-force]
purecrypto ca crl      -dir DIR [-out crl.pem] [-days N]
purecrypto ca show     -dir DIR
purecrypto ca list-templates [-out FILE]
purecrypto ca show-template NAME [-out FILE]
purecrypto ca check-template (-template NAME | -template-file PATH) [-out FILE]
```

`list-templates` lists the built-in names and default lifetimes.
`show-template` prints the [original TOML](../src/bin/purecrypto/templates_builtin/)
including comments. `check-template` uses the same parser as issuance and
prints `OK` on success. It checks syntax, field names and values. You still
need to review the policy and confirm the names to certify. These commands
work without a CA directory or key.

```sh
purecrypto ca show-template tls-server -out server.toml
purecrypto ca check-template -template-file server.toml
purecrypto ca show-template tls-client | purecrypto ca check-template -template-file -
```

For example, save this complete profile as `server.toml` and pass
`-template-file server.toml` to `ca issue` or `ca sign-csr`. A file replaces
the whole built-in profile when both options are present.

```toml
name = "development-server"
default_days = 30

[basic_constraints]
ca = false

[key_usage]
critical = true
digital_signature = true

[extended_key_usage]
server_auth = true

[subject_alt_name]
from_csr = false
dns = ["localhost"]
ip = ["127.0.0.1", "::1"]
```

A sub-CA profile may also use a `[name_constraints]` section. Each key
is a string array of subtrees, one `permitted_*` /
`excluded_*` pair per name form (RFC 5280 §4.2.1.10):

```toml
[name_constraints]
permitted_dns   = [".corp.example"]                 # dNSName
permitted_email = [".corp.example", "ops@corp.example"]  # rfc822Name
permitted_uri   = [".corp.example"]                 # URI host
permitted_dn    = ["/O=Example Corp/C=US"]          # directoryName, -subj syntax
excluded_dns    = ["internal.corp.example"]
```

`-subj` (and the `*_dn` entries) accept `CN`, `O`, `OU`, `C` and
`emailAddress` (also `E`). Unknown keys in any template section are errors.

Issued and revoked certificates are appended to JSON-lines ledgers in `DIR`
(opened without following symlinks). For both `ca issue` and `ca sign-csr`,
the `sans` array in `issued.jsonl` records the final certificate names in
order, including names added by the template. IP addresses use canonical
text without an `IP:` prefix. Existing rows are unchanged. Each new row is
flushed to disk before the command reports success.

The ledgers are the only record of what the CA issued and revoked, so the
commands stop rather than guess when one is damaged: a last row without its
newline is refused before anything is signed, `ca crl` and `ca revoke`
require `revoked.jsonl` once the CA has issued a certificate or published a
CRL, and `ca crl` refuses to sign a list that lacks a serial the current
`DIR/crl.pem` revokes. Restore the file from a backup, or record the serial
again with `ca revoke -serial N -force`.

`ca crl` emits a CRL carrying a monotonic `cRLNumber` from `DIR/crlnumber`.
The same CA-certificate and key checks as `x509 -req` apply. The command
prints the list's `nextUpdate`, which `-days` sets (365 days by default, for
offline roots). Until that date a relying party may keep using the list, and
an attacker who controls its download can keep serving it after a newer one
revoked more certificates, so a CA that can publish on a schedule should
choose a short lifetime, such as `-days 7`.

`ca sign-csr` applies the same subject and SAN vetting as
[`x509 -req`](#subject-and-san-vetting-on--req): the request's
subjectAltName is not certified unless `-copy-csr-san` is given, and a leaf
with no vetted DNS SAN (from `-san`, the request or the template) whose CSR
commonName looks like a DNS name, wildcard, or IP literal is refused.
`-subj "/CN=..."` replaces the request's whole subject
with an operator-supplied one; `-allow-cn-hostname` is the escape hatch that
certifies the host-like commonName anyway. The check applies whenever the
certificate being issued is not a CA: `-ca` is shorthand for
`-template ca-intermediate`, an explicit `-template` wins over it, and
`-ca -template tls-server` is therefore a leaf and vetted like one.

An RSA key (RSASSA-PSS included) must be at least 2048 bits, whether it
comes from a CSR or from `ca issue -pubkey`. CSRs signed with SHA-1 or MD5
are rejected.

## `crl`

```sh
purecrypto crl -in crl.pem -text
purecrypto crl -in crl.pem -verify -CAfile ca.crt
purecrypto crl -in crl.pem -is-revoked -serial 0x1A2B
# Modes combine: verify, then print, then look the serial up.
purecrypto crl -in crl.pem -CAfile ca.crt -verify -text -is-revoked -serial 0x1A2B
```

Every requested mode runs, in a fixed order: the signature check first, then
`-text`, then `-is-revoked`. A failed signature check is fatal — neither the
text nor a revocation answer is printed for a list that did not verify.
Giving `-CAfile` verifies the list whether or not `-verify` is spelled out;
without `-CAfile` the list is used as-is, unauthenticated.

Verification under `-CAfile` checks the signature, that the CRL's issuer is
byte-for-byte the CA certificate's subject, and that the CA's keyUsage (when it
has one) includes `cRLSign`. With `-verify` or `-is-revoked` the list must
also be current: a CRL whose `thisUpdate` is in the future or whose
`nextUpdate` has passed is an error (exit `2`). `-no_check_time` skips that
time check, e.g. to inspect an archived CRL.

| Exit status | Meaning |
| --- | --- |
| `0` | Success. With `-is-revoked`: the serial **is** revoked. |
| `1` | `-is-revoked` only: the serial is **not** revoked. |
| `2` | Any error: bad usage, an unreadable or unparsable CRL or CA file, an invalid `-serial`, a failed verification (signature, issuer, cRLSign), a stale or not-yet-valid CRL. |

An error is therefore never mistaken for "not revoked":
`purecrypto crl ... -is-revoked; [ $? -eq 1 ]` is true only for a list that
was read (and, with `-CAfile`, verified) and does not contain the serial.

`-serial` takes `0x`-prefixed hex (`0x1A2B`, the form `-text` prints and the
form `ca issue` reports; `:` separators allowed), a decimal number (all
digits, no prefix: `6699`), or bare hex containing at least one letter
(`1a2b`). Leading zeros are ignored, so `0x00001A2B` is the same serial.
`-text` prints each entry as `serial=0x...`; an unprefixed all-digit string
is always read as decimal, so copy the prefix along.

## `s_client` / `s_server`

TLS 1.3 by default; `-tls1_2` forces TLS 1.2 (ECDHE-AEAD only, mTLS and
RFC 5077 tickets supported; RSA, ECDSA, Ed25519 and Ed448 certificates —
an EdDSA one goes with the `ECDHE-ECDSA` suites per RFC 8422, an ML-DSA
one is refused, nothing specifies it for TLS 1.2). The same two commands
drive DTLS and QUIC through version flags, described below.
When multiple version flags are present, the last one wins, including
`-tls1_3` and `-quic`. For IPv6, use `-connect [::1]:4433` or
`-accept [::1]:4433`. A bare IPv6 address in `-connect` uses port 443.

```text
purecrypto s_client -connect host:port [-tls1_2 | -tls1_3 | -dtls1_2 | -dtls1_3] [-min_protocol TLSv1.2]
                    [-servername name] [-CAfile bundle.pem] [-insecure] [-showcerts]
                    [-alpn h2,http/1.1] [-cert client.pem -key client.key] [-mtu N]
                    [-groups x25519:secp256r1] [-key-shares x25519,...]
                    [-ciphersuites TLS_AES_128_GCM_SHA256:...] [-reconnect [-early_data FILE]]
                    [-key_update] [-enable_server_rpk -rpk_peer_key pub.pem] [-enable_client_rpk]
                    [-record_size_limit N] [-no_cert_comp | -cert_comp LIST [-cert_comp_own LIST]] [-read_timeout SECS]
                    [-resend N] [-keylogfile keys.log] [-quiet]
                    [-psk_modes psk_dhe_ke:psk_ke] [-psk_identity NAME (-psk HEX | -psk_file FILE) [-psk_hash sha384] [-psk_import [-psk_context STR]]]
                    [-ech-config-list list [-ech-retry-configs-out FILE] | -ech-grease]
purecrypto s_server -cert cert.pem -key key.pem -accept [host:]PORT [-tls1_2 | -tls1_3 | -dtls1_2 | -dtls1_3]
                    [-min_protocol TLSv1.2] [-Verify ca.pem [-enable_client_rpk -rpk_peer_key pub.pem]]
                    [-alpn h2,http/1.1] [-www] [-naccept N] [-mtu N] [-no_cookie] [-groups x25519:secp256r1]
                    [-prefer-group NAME] [-ciphersuites TLS_AES_128_GCM_SHA256:...]
                    [-no_ticket] [-early_data [-max_early_data N]]
                    [-key_update] [-status_file resp.der] [-enable_server_rpk] [-record_size_limit N]
                    [-no_cert_comp | -cert_comp LIST [-cert_comp_own LIST]] [-keylogfile keys.log] [-quiet]
                    [-psk_modes psk_dhe_ke:psk_ke] [-psk_identity NAME (-psk HEX | -psk_file FILE) [-psk_hash sha384] [-psk_import [-psk_context STR]]]
                    [-ech-key key.bin -ech-config config.bin]
```

```sh
purecrypto s_client -connect example.com:443                       # verifies against the embedded roots
purecrypto s_client -connect 127.0.0.1:8443 -CAfile ca.crt -servername leaf.example
purecrypto s_client -connect 127.0.0.1:8443 -insecure -quiet       # skip cert verify (prints a WARNING)
purecrypto s_client -connect example.com:443 -alpn h2,http/1.1     # ALPN
purecrypto s_client -connect example.com:443 -keylogfile keys.log  # NSS SSLKEYLOGFILE for Wireshark
purecrypto s_client -connect server:443 -cert client.pem -key client.key   # mTLS

purecrypto s_server -cert server.pem -key server.key -accept 4433        # echo
purecrypto s_server -cert server.pem -key server.key -accept 4433 -www   # one fixed HTTP response
purecrypto s_server -cert server.pem -key server.key -accept 8443 -Verify client-ca.pem   # require + verify client certs

# Resume: two connections, the second offering the first one's ticket and
# 0-RTT data; the server accepts two connections and 0-RTT.
purecrypto s_server -cert server.pem -key server.key -accept 4433 -naccept 2 -early_data
purecrypto s_client -connect 127.0.0.1:4433 -CAfile ca.crt -reconnect -early_data first.txt
```

After the handshake both commands print the negotiated parameters to
stderr, one `key: value` line per fact, so a harness can grep each one
(this is what `tools/interop/run.sh` checks against the peer's own log):

```text
cipher suite: TLS_AES_128_GCM_SHA256
key exchange: X25519MLKEM768
HelloRetryRequest: no
resumed: no
PSK mode: none                       # psk_ke | psk_dhe_ke | none (TLS 1.3)
external PSK: none                   # the identity, when one authenticated the handshake
early data: none                     # accepted | rejected | none
peer certificate: X.509 (2)          # raw public key | none
peer signature: ed25519              # IANA SignatureScheme name of the peer's handshake signature | none
peer certificate compression: none   # zlib | brotli | zstd when the peer compressed its certificate
own certificate: X.509               # server (and an RPK client): raw public key
own certificate compression: zlib    # likewise for the certificate this side sent
OCSP staple: no                      # client
record_size_limit: not negotiated
…
KeyUpdate: sent 1, received 1        # once the data phase is over
close_notify: received               # the peer ended the session properly
```

Behaviour worth knowing:

- The client offers `X25519MLKEM768` first, then `x25519`, `secp256r1`,
  `secp384r1`, and after those the RFC 10024 NIST-curve hybrids
  `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` and `secp521r1`, with a key
  share for the first three (the browsers' set; a share for each of the
  other four would add some 3 kB and a P-384 scalar multiplication to every
  ClientHello; a server that wants one asks with a HelloRetryRequest); all three TLS 1.3 suites; and Ed25519, Ed448, ECDSA
  and RSA peer signatures. `-key-shares x25519` (a comma-separated list)
  pre-shares keys for those groups only: every group is still offered, and
  a server preferring another answers with a HelloRetryRequest.
- `-groups x25519:secp256r1` (colon- or comma-separated, `openssl -groups`
  spelling, any case; `p256` / `P-256` / `p521` are accepted too) restricts
  and orders the groups. On the client it is the `supported_groups` offer,
  with a share for each (narrow those further with `-key-shares`) — so
  `-groups SecP384r1MLKEM1024` offers and shares that hybrid alone. On the
  server it is
  the accept-set in *server* preference: the first listed group the client
  shared wins, and a client that shared none of them but offered one is
  sent a HelloRetryRequest for it. `-ciphersuites TLS_AES_128_GCM_SHA256:…`
  restricts and orders the TLS 1.3 suites the same way: the client's offer,
  or the server's accept-set in *server* preference (the first listed suite
  the client offered wins; a client offering none of them is refused).
- `s_server -prefer-group NAME` (`x25519`, `secp256r1`, `secp384r1`,
  `secp521r1`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`)
  makes the server ask, by HelloRetryRequest, for that group
  whenever the client offers it without a key share. After the handshake the
  server prints the SNI it was sent (`SNI: …`).
- `-min_protocol TLSv1.2` widens the pinned TLS 1.3 client or server into a
  version-spanning one (1.2..=1.3), the fallback `openssl` performs by
  default; the `connected:` / `handshake complete:` line says which was
  negotiated.
- `s_server` issues a session ticket after every TLS **or DTLS** handshake
  (under a per-process random key; `-no_ticket` turns it off) and,
  with `-naccept N`, serves N connections in a row, so a client can come
  back and resume. `-early_data` accepts 0-RTT on a resumed connection
  (`-max_early_data` caps it, default 16384) and echoes it like any other
  input: early data is replayable (RFC 8446 §8), this is a test server.
  `s_client -reconnect` connects twice — the first time only to be issued a
  ticket — and offers it on the second connection; `-early_data FILE` sends
  the file as 0-RTT with that offer, and re-sends it as ordinary data if
  the server rejected it (as one does after a HelloRetryRequest). The first
  connection sends nothing and waits 2 s for a ticket; a server that bundles
  its NewSessionTickets with its first write instead (Apple's
  Network.framework does) gets a `close_notify` then, and the tickets that
  come back with its own goodbye are used. These work over TLS and over DTLS:
  DTLS 1.3 rides RFC 8446 §2.2 / §4.2.10 (RFC 9147), DTLS 1.2 resumes by RFC
  5077 ticket with the abbreviated handshake (no 0-RTT: `-early_data` is
  refused). Over DTLS the reconnecting `s_client` reuses its UDP source
  port, and `s_server -naccept` keeps one unconnected socket and services
  each client by address, so a peer whose resumed connection comes from a
  fresh port is handled too. DTLS 1.3 0-RTT is accepted only from the
  address the ticket was issued to (RFC 9147 §5.1), so a resumption that
  takes a cookie HelloRetryRequest (or comes from a new address) resumes
  1-RTT with its early data rejected. While it serves one client, the DTLS
  server lets no ClientHello end that session by itself: one from another
  address waits until the session is over, one from the client's own address
  must first answer a cookie challenge (RFC 6347 §4.2.8, RFC 9147 §5.11;
  with `-no_cookie` too). A DTLS handshake that fails does not count
  towards N.
- PSK key-exchange modes and external PSKs (TLS 1.3 over TCP; RFC 8446
  §4.2.9 / §4.2.11). `-psk_modes psk_dhe_ke:psk_ke` sets the modes a PSK —
  a resumption ticket or an external one — may be used with, in preference
  order (the client advertises them; the server selects among them). The
  default is `psk_dhe_ke` only. **`psk_ke` gives up forward secrecy** (the
  PSK becomes the only secret in the key schedule), so add it only for a
  constrained peer; the report's `PSK mode:` line says which was used, and
  `key exchange: none` on a `psk_ke` handshake confirms no (EC)DHE ran.
  `-psk_identity NAME -psk HEX` provisions an external PSK (OpenSSL's flag
  names), authenticating the handshake by the key with no certificate on
  either side; the key must be high-entropy (see
  [recommended-usage](recommended-usage.md)). Prefer `-psk_file FILE` (hex
  or raw bytes) over `-psk HEX`: a key on the command line is visible to
  every local user through `ps` / `/proc/<pid>/cmdline`, and the tool warns
  when it is used that way. `-psk_hash sha384` pairs it
  with the SHA-384 suite instead of SHA-256. `-psk_import` (optionally
  `-psk_context STR`) runs the pair through the RFC 9258 importer rather
  than using the key as given, which is what a BoringSSL peer expects. On
  `s_server`, `-cert` / `-key` may be omitted when `-psk` is given: a
  TLS-1.3-only server that authenticates every client by an external PSK
  needs no certificate.
- `-key_update` (either side, TLS 1.3 and DTLS 1.3) sends
  `KeyUpdate(update_requested)` right after the handshake, before any
  application data; the tally line at the end shows the peer's reply. A
  peer's own `KeyUpdate(update_requested)` is answered in kind.
- RFC 7250 raw public keys: `s_server -enable_server_rpk` sends the bare
  public key of `-key` (no chain) to a client that offers
  `server_certificate_type = RawPublicKey`; `s_client -enable_server_rpk`
  offers it (X.509 still accepted) and must pin the server's key with
  `-rpk_peer_key FILE` (a `PUBLIC KEY` PEM, as `pkey -pubout` writes; several
  blocks form an allowlist), since there is no chain to validate. The other
  direction is `s_client -cert … -key … -enable_client_rpk` (present the
  identity as a raw key when the server asks for a certificate) against
  `s_server -Verify ca.pem -enable_client_rpk -rpk_peer_key FILE` (accept
  raw client keys from that allowlist). `-Verify` is what makes the server
  request a client identity at all, so `-enable_client_rpk` without it is
  refused, as is an `-rpk_peer_key` on either side without the
  `-enable_*_rpk` flag it belongs to.
- `s_server -status_file resp.der` staples a DER OCSP response (RFC 6066 §8;
  on TLS 1.3 in the leaf's `status_request` entry); the client always asks,
  validates a staple against the chain, and reports `OCSP staple: yes`.
- `-record_size_limit N` (64..=16385) advertises RFC 8449.
- RFC 8879 certificate compression (a build with `cert-compression`) is on
  by default in both directions: the client advertises what it accepts for
  the server's certificate in its ClientHello, the server what it accepts
  for the client's certificate in its CertificateRequest (`-Verify`), and
  each side compresses its own certificate with the first of its
  algorithms the peer listed — zstd, zlib, brotli, in that order (zstd
  has the best ratio and the cheapest decoder; brotli's encoder is a
  hundred times the cost of the others for the worst ratio). A
  certificate is compressed once per configuration, not per handshake.
  `-no_cert_comp` turns it off in both directions; `-cert_comp LIST` sets
  the algorithms accepted for the peer's certificate (names or codepoints,
  comma-separated, in preference order; `none` for an empty list) and,
  unless `-cert_comp_own LIST` sets the send side separately, the ones
  this side compresses its own certificate with — so `-cert_comp zstd`
  pins both directions to zstd. The `… certificate compression:` report
  lines say what happened on each certificate.
- `s_client -read_timeout SECS` (default 5) is how long the client waits for
  more data after the last byte before ending the session with
  `close_notify`; it then waits, bounded by the same timeout, for the
  peer's `close_notify` and reports whether it came. `0` waits for the
  server's `close_notify` (or for the end of the connection) without limit.
- `s_server` is a one-shot test server: it accepts one connection, exchanges
  data, and exits (over TCP it also gives up after 60 s without a client).
  TLS, DTLS and QUIC servers all accept `-accept host:port`. A bare port
  binds `127.0.0.1`.
- Neither end of a TCP connection waits for ever: the handshake may take
  20 s in all on `s_server` and 45 s on `s_client`, connecting 20 s per
  address of the server, and a peer that reads nothing of what it is sent
  for 20 s (`s_server`) or 60 s (`s_client`) ends the session.
- `-accept 0` (or `host:0`) lets the kernel pick a free port. All three
  servers print the address they actually bound in their `listening on …`
  stderr banner, so a harness can start the server first and read the port
  back from that line, rather than probing for a free port and hoping nobody
  takes it before the server binds. `-quiet` suppresses the banner.
- A TCP stream that ends without a TLS `close_notify` — a bare FIN, or a
  read error such as a connection reset — is reported as a possible
  truncation on stderr and the client exits non-zero. (A read *timeout* is
  not an end of stream: the client then closes the session itself.)
- `-key` must match `-cert`; a mismatch is refused before listening.
- `-Verify` (client certificate authentication) works over DTLS as over
  TCP: the DTLS server sends a `CertificateRequest`, verifies the client's
  chain against the CA file and reports it as `peer certificate: X.509`.
- `-keylogfile` is opened without following symlinks and refused if the
  file is readable by others, belongs to another user or has a second hard
  link (the last three on Unix).

## Encrypted Client Hello: `generate-ech`, `-ech-*`

Encrypted Client Hello (ECH, [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849))
hides the real server name, ALPN and the rest of the ClientHello from the
network: the client encrypts that *inner* hello to a public key the server
publishes (an `ECHConfigList`, normally in a DNS HTTPS record) and sends an
*outer* hello naming only the configuration's `public_name`. It needs a
binary built with the `ech` feature (`cargo build --features ech`, or
`cargo install purecrypto --features ech`); without it the ECH flags are
refused rather than ignored. TLS 1.3 over TCP only.

```text
purecrypto generate-ech -public-name NAME -out-ech-config-list list.bin
                        -out-ech-config config.bin -out-private-key key.bin
                        [-config-id N] [-max-name-length N]
purecrypto s_client … -ech-config-list list.bin [-ech-retry-configs-out retry.bin]
purecrypto s_client … -ech-grease
purecrypto s_server … -ech-key key.bin -ech-config config.bin
```

The files use BoringSSL's formats, so keys move between `purecrypto` and
`bssl generate-ech` / `bssl server -ech-key … -ech-config …` /
`bssl client -ech-config-list …` unchanged:

- **`ECHConfigList`** (`-out-ech-config-list`, `-ech-config-list`) — the wire
  list a DNS HTTPS record's `ech=` parameter carries. `s_client` also takes it
  base64-encoded, as DNS tooling prints it.
- **`ECHConfig`** (`-out-ech-config`, `-ech-config`) — one wire config.
- **private key** (`-out-private-key`, `-ech-key`) — the raw HPKE private key
  (32 bytes: `generate-ech` makes DHKEM(X25519, HKDF-SHA256) keys offering
  AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305). Written mode 0600 and never
  over an existing file.

`s_client -ech-config-list` seals the `-servername` hello and prints
`ECH: accepted` once the server confirms it. If the server cannot decrypt it
(a stale configuration), it completes the handshake as `public_name` instead;
the client verifies the certificate for that name, prints `ECH: rejected` and
the server's `retry_configs` (base64; `-ech-retry-configs-out` also saves them
as an `ECHConfigList` to retry with), sends `ech_required` and exits non-zero
— such a connection is never used for data. `-ech-grease` sends a
look-alike extension without a configuration (and prints
`ECH: GREASE (not negotiated)`). `s_server` reports `ECH: accepted` or
`ECH: not accepted` next to the SNI it handshook on, and sends its own
configuration as `retry_configs` whenever it rejects.

```sh
# A server with an ECH key, and a client that hides secret.example behind
# public.example (the certificate should cover both names).
purecrypto generate-ech -public-name public.example -out-ech-config-list ech.list \
                        -out-ech-config ech.cfg -out-private-key ech.key
purecrypto s_server -cert server.crt -key server.pem -accept 8443 -www \
                    -ech-key ech.key -ech-config ech.cfg
purecrypto s_client -connect 127.0.0.1:8443 -CAfile ca.crt -servername secret.example \
                    -ech-config-list ech.list

# A public ECH deployment: fetch the ECHConfigList from DNS (the `ech=` value
# of the HTTPS record, base64) and look for `sni=encrypted`.
purecrypto s_client -connect crypto.cloudflare.com:443 -ech-config-list cf-ech.b64 \
                    < request.txt     # GET /cdn-cgi/trace
```

## DTLS: `s_dtls_client` / `s_dtls_server`

DTLS runs the TLS handshake over UDP. Use the dedicated commands or pass
`-dtls1_2` / `-dtls1_3` to `s_client` / `s_server`; the two forms are
equivalent.

```sh
purecrypto s_dtls_server -dtls1_2 -accept 0.0.0.0:5684 -cert cert.pem -key key.pem
purecrypto s_dtls_client -dtls1_2 -connect localhost:5684

purecrypto s_dtls_server -dtls1_3 -accept 0.0.0.0:5685 -cert cert.pem -key key.pem
purecrypto s_dtls_client -dtls1_3 -connect localhost:5685
```

The server performs a HelloVerifyRequest (1.2) or HelloRetryRequest cookie
(1.3) exchange before allocating per-connection state; `-no_cookie` disables
it for tests only, since a cookie-less DTLS server is a UDP reflection
amplifier. Both directions run a 64-bit sliding-window replay filter. The
default record size is 1200 bytes; override with `-mtu`.

Both commands print the same `key: value` negotiated-parameter report as
their TCP counterparts (`connected: DTLSv1.3` / `handshake complete:
DTLSv1.3`, `cipher suite:`, `key exchange:`, `HelloRetryRequest:` — `yes`
whenever the server's cookie exchange ran — and, at the end, `KeyUpdate:
sent N, received M` and `close_notify:`), so `tools/interop/run.sh` checks
DTLS cases the way it checks TLS ones. `-groups`, `-key-shares` and
`-ciphersuites` pin the client's offer and `-groups` the server's accept
set as over TCP; `-key_update` (DTLS 1.3 only, RFC 9147 §8) rekeys right
after the handshake and asks the peer to. The session ends with a
`close_notify` in a protected record, answered in kind, and the client
waits `-read_timeout` seconds for the peer's before reporting.

Over a lossy path both commands keep a connection going for as long as the
*other* side may still be inside its handshake. A flight is retransmitted
on the engine's timer (1 s, doubling; the handshake may take 45 s in all),
and the side that finishes first does not stop there: the DTLS 1.3 client
retransmits its Finished until the server has acknowledged it (RFC 9147
§5.8.1, §7) and only then sends its input and, later, its `close_notify`;
the servers keep answering a retransmitted client Finished — with the ACK
on DTLS 1.3, with their final flight on DTLS 1.2 (RFC 6347 §4.2.4) — and,
while the client has not been heard from since the handshake, put off
their idle `close_notify` by up to 20 s. (A `close_notify` that reaches a
peer still in its handshake fails that handshake.) The server otherwise
ends a session after 5 s in which nothing from the client authenticated,
and after 10 minutes in any case. Application data is not retransmitted by
DTLS: `s_client -resend N` sends the input again, up to N more times, each
time `-read_timeout` passes without an answer.

Connection IDs (RFC 9146; RFC 9147 §9 on DTLS 1.3) let a server find a
connection whose 4-tuple changed — a NAT rebinding, a client that moved
networks. `-cid HEX` (either side) negotiates them and receives under that
exact CID (`-cid ""` for a zero-length one: this side sends with the
peer's CID but asks for none), `-cid_len N` under a random N-byte one
(1..=20). The report then carries `connection id: rx=HEX tx=HEX` — `rx`
the CID the peer puts in its records, `tx` the one this side puts in its
(each side's `rx` is the other's `tx`; `empty` for a zero-length one) —
or `connection id: none`. A server given either option keeps its socket
unconnected and follows the client to a new address only once an
authenticated record under the connection's CID, newer than every record
before it, arrives from there (RFC 9146 §6), reporting `peer address
updated: OLD -> NEW`; it sends nothing to the new address beyond what it
received from it (an echo, the `close_notify`), so a spoofed source cannot
make a reflector of it — an application that answers with more must test
the new address first (RFC 9147 §9). `s_client -rebind` (with `-cid` /
`-cid_len`) is the client side of that: after the first exchange it moves
to a new local port — on DTLS 1.3 also to a fresh CID the server issued
on request (`RequestConnectionId` / `NewConnectionId`) — reports
`rebind: OLD -> NEW`, and sends its input again.

```sh
purecrypto s_dtls_server -dtls1_3 -accept 0.0.0.0:5685 -cert cert.pem -key key.pem -cid_len 4
printf 'ping' | purecrypto s_dtls_client -dtls1_3 -connect localhost:5685 -cid_len 4 -rebind
```

Client certificates work over both DTLS versions: `s_server -Verify`
requests and verifies one, `s_client -cert/-key` presents one (RFC 9147
over the RFC 8446 handshake; RFC 6347 over RFC 5246). Not implemented over
DTLS, and refused up front: resumption and 0-RTT (`-reconnect`,
`-early_data`, `-naccept`), raw public keys, `-record_size_limit`, ECH.

## QUIC: `q_client` / `q_server`

QUIC v1 (RFC 9000) and v2 (RFC 9369) over UDP, secured by TLS 1.3 keys, with
RFC 9368 compatible/incompatible version negotiation. Use the dedicated
commands or pass `-quic` to `s_client` / `s_server`. The two commands speak
a small echo protocol that the interop matrix in `tools/quic-interop/` also
implements on the quic-go side: the server echoes every client-initiated
bidirectional stream, answers every client-initiated unidirectional stream
on a unidirectional stream of its own, and echoes every DATAGRAM frame (RFC
9221); the client sends stdin on one stream (or as DATAGRAMs) and writes the
reply to stdout. ALPN is mandatory (RFC 9001 §8.1).

The server's buffering is bounded. A bidirectional echo stops reading once
256 KiB are waiting to be written back. A unidirectional stream is answered
only after its FIN, so it has to be held in full: one that exceeds 256 KiB —
or a connection whose unidirectional streams and pending replies together
exceed 2 MiB — is closed with application error `0x1` (`uni stream backlog
exceeded`).

```text
purecrypto q_client -connect host:port -alpn proto [-insecure] [-servername name] [-CAfile bundle.pem]
                    [-uni | -datagram] [-exchanges N] [-pause ms] [-migrate] [-switch-cid] [-rotate-cids]
                    [-reconnect [-early-data]] [-key-update] [-ciphersuites list] [-groups list]
                    [-key-shares groups] [-close-code N] [-close-reason text] [-idle-timeout ms]
                    [-linger ms] [-quic_versions v1,v2] [-timeout secs] [-keylogfile keys.log] [-quiet]
purecrypto q_server -cert cert.pem -key key.pem -accept host:port -alpn proto [-www] [-retry]
                    [-early-data] [-key-update] [-switch-cid] [-rotate-cids] [-ciphersuites list] [-groups list]
                    [-idle-timeout ms] [-quic_versions v1,v2] [-reset-key hex32 | -reset-key-file FILE] [-naccept N] [-timeout secs]
                    [-keylogfile keys.log] [-quiet]
```

These are all the options the QUIC driver has. The TLS / DTLS options it
does not implement — `-Verify`, raw public keys, `-psk*`, ECH, the client's
`-cert` / `-key`, `-no_ticket`, `-early_data` and `-key_update` (spelled
`-early-data` and `-key-update` here), … — are refused rather than ignored,
as are the QUIC-only ones over TLS and DTLS.

```sh
purecrypto q_server -accept 0.0.0.0:4434 -cert cert.pem -key key.pem -alpn h3
purecrypto q_client -connect localhost:4434 -alpn h3
```

Both print what the handshake negotiated on stderr (`negotiated: alpn=…
suite=… version=v1|v2 resumed=… early_data=… retry=… group=… hrr=…`), one line per stream with
the byte count and SHA-256 of what arrived, and how the connection ended
(`closed: application error 0x0 () by peer`, `closed: idle timeout`,
`closed: stateless reset`).

Client options:

- `-uni` sends stdin on a unidirectional stream and prints the server's
  unidirectional reply; `-datagram` sends each line of stdin as one DATAGRAM
  frame and prints the echoes (unreliable: it stops waiting after 2 s).
- `-exchanges N` repeats the exchange on fresh streams, `-pause ms` apart.
  `-migrate` rebinds to a new UDP socket between exchanges (a client
  migration, RFC 9000 §9, probed with a PATH_CHALLENGE); `-switch-cid`
  moves to a spare server-issued connection ID and retires the old one
  (§5.1.2).
- `-rotate-cids` issues a fresh set of local IDs and asks the peer to
  retire the previous set. Watch stderr for the request and completion.
  Use multiple exchanges so the peer has time to reply, for example
  `-rotate-cids -exchanges 3 -pause 200`. A short exchange may finish
  before the peer has sent all retirements.
- `-reconnect` connects a second time with the first connection's session
  ticket; with `-early-data` the second connection's data goes out as 0-RTT
  when the ticket permits it. The log reports `resumed=yes` and
  `early_data=accepted|rejected|offered|none`.
- `-key-update` initiates a 1-RTT key update once the handshake is
  confirmed and reports when the peer's reply in the new phase confirms it.
- `-quic_versions v1,v2` sets the QUIC versions to offer, in preference
  order (RFC 9368/9369). The first is the client's original/first-flight
  version; the rest are offered for a compatible upgrade. A server that
  cannot parse the first flight answers with a Version Negotiation packet
  and the client restarts with a version both support. Default:
  `v1,v2` (v1 on the wire, v2 offered). The negotiated version shows in the
  `version=` field of the report.
- `-ciphersuites` restricts the offered TLS 1.3 suites (OpenSSL names,
  `:`-separated); `-groups` restricts and orders the offered groups and
  `-key-shares` the groups a `key_share` is sent for, both as `s_client`
  takes them (the same seven groups; a ClientHello whose shares outgrow one
  Initial datagram is carved into as many as it takes).
- `-close-code N` / `-close-reason text` set the application error the
  final CONNECTION_CLOSE carries (default `0`). `-idle-timeout ms` sets the
  advertised `max_idle_timeout` (default 60 000). `-linger ms` keeps the
  connection open and idle after the exchanges until the peer closes it or
  the time elapses, so an idle timeout or a stateless reset can be observed.

Server options:

- `-retry` validates client addresses with a Retry packet before committing
  state (§8.1.2). `-early-data` accepts 0-RTT on resumed connections (the
  echo has nothing to lose to a replay; do not copy this into a server whose
  early requests are not idempotent). Session tickets are always issued
  (a fresh ticket key per process).
- `-key-update` initiates a key update on every connection once the client
  has acknowledged HANDSHAKE_DONE; `-switch-cid` switches to a spare
  client-issued connection ID. `-rotate-cids` asks the client to switch
  to fresh server-issued IDs once per connection after confirmation.
- `-quic_versions v1,v2` sets the QUIC versions the server accepts and lists
  in Version Negotiation packets, in preference order (RFC 9368 §5). The
  server picks the negotiated version from the client's offer using this
  order (the client's is advisory). Default: `v1,v2`.
- `-reset-key hex32` fixes the stateless-reset key (§10.3.1) so a restarted
  server still resets the connections its predecessor held; random
  otherwise. `-reset-key-file FILE` (hex or raw bytes) keeps the key off the
  command line, where `-reset-key` is visible to every local user (the tool
  warns).
- `-naccept N` exits after N connections have ended (default 1; `0` keeps
  serving until `-timeout secs`, default 30, elapses). `-www` answers the
  first bidirectional stream with a canned body instead of echoing.
- `-ciphersuites` and `-groups` are the accept-sets in server preference,
  as `s_server` takes them (a client that offered a listed group without a
  share is sent a HelloRetryRequest for it).

Only the `s_client -quic` direction is available from OpenSSL; both roles
are exercised against quic-go by `tools/quic-interop/run.sh` (see
[`validation.md`](validation.md)).

## Cookbook

### CA plus leaf with EC keys

```sh
purecrypto genpkey -algorithm EC -curve P-384 -out ca.pem
purecrypto x509 -new -ca -days 3650 -key ca.pem -subj "/CN=My CA" -out ca.crt

purecrypto genpkey -algorithm EC -curve P-384 -out leaf.pem
purecrypto req -key leaf.pem -subj "/CN=leaf.example" \
               -addext "subjectAltName=DNS:leaf.example" -out leaf.csr
purecrypto x509 -req -in leaf.csr -CA ca.crt -CAkey ca.pem \
                -san leaf.example -out leaf.crt
```

The `-san` here is what makes the issuance valid: without a vetted SAN the
CSR's `/CN=leaf.example` looks like a host name and the command refuses. Add
`-copy-csr-san` to certify the request's own list, `-subj` to substitute your
own subject, or `-allow-cn-hostname` to override.

### The same with the `ca` subcommand, plus revocation

```sh
purecrypto ca init -dir ./myca -cn "My CA" -algorithm EC -curve P-384
purecrypto ca sign-csr -dir ./myca -in leaf.csr -san leaf.example -out leaf.crt
purecrypto ca revoke -dir ./myca -serial 0x<serial printed by sign-csr> -reason superseded
purecrypto ca crl -dir ./myca -out myca.crl
purecrypto crl -in myca.crl -verify -CAfile ./myca/root.crt
```

### A composite ML-DSA + P-384 CA issuing a classical leaf

The root's signatures need both its ML-DSA-65 and its P-384 half to verify;
the leaf stays P-384, so any TLS 1.3 peer that trusts the root can use it.

```sh
purecrypto genpkey -algorithm MLDSA65-ECDSA-P384 -out ca.pem
purecrypto x509 -new -ca -days 3650 -key ca.pem -subj "/CN=Composite Root" -out ca.crt

purecrypto genpkey -algorithm EC -curve P-384 -out leaf.pem
purecrypto req -key leaf.pem -subj "/CN=127.0.0.1" \
               -addext "subjectAltName=IP:127.0.0.1" -out leaf.csr
purecrypto x509 -req -in leaf.csr -CA ca.crt -CAkey ca.pem -san 127.0.0.1 -out leaf.crt

purecrypto s_server -cert leaf.crt -key leaf.pem -accept 8443 -www &
purecrypto s_client -connect 127.0.0.1:8443 -CAfile ca.crt
```

### A post-quantum signature key and its public counterpart

```sh
purecrypto genpkey -algorithm ML-DSA-65 -out mldsa.pem
purecrypto pkey -in mldsa.pem -text                       # ML-DSA-65 private key
purecrypto pkey -in mldsa.pem -pubout > mldsa.pub.pem     # PKIX SPKI
echo -n hello > msg
purecrypto pkeyutl sign   -inkey mldsa.pem -in msg -out msg.sig
purecrypto pkeyutl verify -inkey mldsa.pub.pem -pubin -sigfile msg.sig -in msg
```

### A two-process mTLS handshake on one host

```sh
# CA + server cert + client cert, all ML-DSA-65
purecrypto genpkey -algorithm ML-DSA-65 -out ca.pem
purecrypto x509 -new -ca -days 3650 -key ca.pem -subj "/CN=Local CA" -out ca.crt
purecrypto genpkey -algorithm ML-DSA-65 -out server.pem
purecrypto req -key server.pem -subj "/CN=127.0.0.1" \
               -addext "subjectAltName=IP:127.0.0.1" -out server.csr
purecrypto x509 -req -in server.csr -CA ca.crt -CAkey ca.pem \
                -san 127.0.0.1 -out server.crt
purecrypto genpkey -algorithm ML-DSA-65 -out client.pem
purecrypto req -key client.pem -subj "/CN=alice" -out client.csr
purecrypto x509 -req -in client.csr -CA ca.crt -CAkey ca.pem -subj "/CN=alice" -out client.crt

# Terminal 1: server requires + verifies client certs against ca.crt
purecrypto s_server -cert server.crt -key server.pem -accept 8443 -Verify ca.crt -www

# Terminal 2: client presents its cert + key
purecrypto s_client -connect 127.0.0.1:8443 -CAfile ca.crt \
                    -cert client.crt -key client.pem -alpn http/1.1 \
                    -keylogfile keys.log
```

### Encrypt a file with a password-derived key

```sh
purecrypto rand 16 -binary -out salt.bin
purecrypto kdf argon2 -variant 2id -password-file - -salt "$(xxd -p salt.bin)" \
                      -t-cost 3 -m-cost 65536 -len 32 -binary -out k.bin
purecrypto rand 12 -binary -out nonce.bin
purecrypto enc -alg AES-256-GCM -keyfile k.bin -nonce "$(xxd -p nonce.bin)" -in secret.txt -out secret.enc
purecrypto enc -alg AES-256-GCM -keyfile k.bin -nonce "$(xxd -p nonce.bin)" -d -in secret.enc -out secret.dec.txt
```
