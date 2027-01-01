# purecrypto demo site

A Vue 3 + Vite single-page site that runs the **real** purecrypto library in the
browser via WebAssembly. Every demo calls the crate's C ABI (the `ffi` feature)
compiled to `wasm32-unknown-unknown`; there are no JavaScript crypto shims.

Deployed to GitHub Pages by [`.github/workflows/pages.yml`](../.github/workflows/pages.yml).

Use the left and right arrow keys, Home or End to move between tool tabs.
Enter or Space opens the focused tool. Moving focus alone preserves the
current results. Save generated keys before opening another tool.

## How it works

- The crate is built as a wasm `cdylib` with the `ffi` feature. It exports the
  `pc_*` C functions plus `pc_malloc` / `pc_free` (so JS can place buffers in
  linear memory), and imports `purecrypto.random_get` for entropy.
- [`src/lib/purecrypto.js`](src/lib/purecrypto.js) is a small, dependency-free
  bridge: it wires `purecrypto.random_get` to `crypto.getRandomValues`, marshals
  bytes through the allocator, and wraps the `pc_*` calls in an ergonomic API.
- Serve `purecrypto.wasm` as `application/wasm` so the browser can compile
  it while downloading. Other content types use a buffered load. If the
  download fails, select **Retry** in either the demos or tools section.

## Hash text or bytes

Choose UTF-8, hex, Base64 or Base64url input. The size shown is the number
of bytes hashed after decoding. Hex allows whitespace and requires two
digits per byte. Base64 accepts complete or omitted padding. Invalid input
clears the previous result. Empty input hashes the empty message.

Display the digest as hex, standard Base64 or unpadded Base64url. Paste an
expected digest in the selected output format for a local comparison.
Changing the display or expected value reuses the computed digest.

## Hash a file

Choose a single digest, SHA-256 and BLAKE3 together, or the full available
set. Each selection streams the file once and reuses a 64 KiB WebAssembly
input buffer. In browsers with Web Workers, files of 256 KiB or more are
read and hashed in a separate worker so the page stays responsive.
Choosing another algorithm reads the current file again. Dropping a
replacement file, pressing Cancel or leaving the tab stops the active job.

Paste an expected hexadecimal digest to compare it with the selected results
without rereading the file. **Save JSON** exports the filename, size in bytes
and a list of algorithms, digest lengths in bits and lowercase hex values.
Processing and export happen locally in the browser.

## Generate a keypair

Choose an algorithm and its parameters, then select **Generate keypair**.
Save the PEM files before clearing the results or leaving the tool.
In browsers with Web Workers, RSA key generation runs in a separate
worker that reuses the compiled WebAssembly module. **Cancel**, changing
parameters or leaving the tool stops the worker. This also applies when
generating an RSA key for a certificate request.

## Create or verify a certificate request

The CSR tab accepts DNS names, IPv4 and IPv6 literals, `email:` addresses and
`URI:` values. Separate entries with commas. You can generate a new key or
supply a private key, which is cleared from the form once the request is
created. Save any generated private key before leaving the tab.

To check a request without a private key, choose **Verify a request** and
paste the PEM or select a PEM or DER file. The tool verifies the signature
and shows what the request asks for: every subject attribute, every alternative
name, the other extensions, whether it asks for a CA certificate, the key type
and the SHA-256 public-key pin. It refuses a request it cannot show in full,
such as one with an `otherName`. Save the request or its public key as DER. A
valid signature does not authorize the names.

## Inspect a certificate

Open a DER certificate or a PEM bundle. Select a certificate to see its
subject, issuer, validity, names, usage constraints, fingerprints and
SHA-256 public-key pin. Save the selected certificate as PEM or DER, its
public key as SPKI DER, or the report as JSON. Bundle order is preserved.
The analyzer uses the original SPKI bytes for the pin.

Enter a DNS name or IP address for a local comparison with the TLS name
matcher. This check does not validate a chain, consult a trust store or
check revocation. A self-signed label means the issuer and subject names
match byte for byte and the certificate signature verifies with its own key.

## Develop locally

```sh
cd web
npm install
npm run wasm     # builds purecrypto.wasm from the crate into public/
npm run smoke    # validates the JS <-> wasm bridge (real crypto, headless)
npm run dev      # http://localhost:5173
```

`npm run build` produces the static site in `dist/`. `npm run dom-smoke` mounts
the built bundle in jsdom and asserts every live demo produces valid output.

The site's base path defaults to `/purecrypto/` (a GitHub project page). Override
with `PAGES_BASE=/ npm run build` for a user page or custom domain.
