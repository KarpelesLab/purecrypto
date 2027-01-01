// Validates the JS<->wasm bridge against the real purecrypto.wasm, headless.
// Run: node web/scripts/smoke.mjs
import { readFileSync } from 'node:fs';
import { webcrypto, X509Certificate, createHash, createPublicKey } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

if (!globalThis.crypto) globalThis.crypto = webcrypto;

const here = path.dirname(fileURLToPath(import.meta.url));
const wasmPath = path.join(here, '..', 'public', 'purecrypto.wasm');

// Shim fetch(url) -> the local wasm bytes so lib/purecrypto.js loads unchanged.
const bytes = readFileSync(wasmPath);
let downloads = 0;
globalThis.fetch = async () => {
  if (++downloads === 1) throw new Error('offline');
  return new Response(bytes, { headers: { 'Content-Type': 'application/octet-stream' } });
};
if (!globalThis.atob) globalThis.atob = (b64) => Buffer.from(b64, 'base64').toString('binary');

let pass = 0, fail = 0;
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
function check(name, cond, detail = '') {
  if (cond) { pass++; console.log(`  ok   ${name}`); }
  else { fail++; console.log(`  FAIL ${name} ${detail}`); }
}

const pc = await import('../src/lib/purecrypto.js');
const first = pc.load('purecrypto.wasm');
check('concurrent callers share the load', first === pc.load('purecrypto.wasm'));
const failure = await first.catch((e) => e);
check('fetch failure leaves the bridge uninitialized', failure?.message === 'offline' && !pc.ready());
await pc.load('purecrypto.wasm');
await pc.load('purecrypto.wasm');
check('retry uses buffered fallback and reuses the instance', pc.ready() && downloads === 2);

// Run with and without recent Uint8Array codecs. The browser fallback
// must accept the same inputs, including optional Base64 padding.
function checkCodecs(label) {
  const values = Uint8Array.from({ length: 256 }, (_, i) => i);
  const expected = Buffer.from(values);
  const long = Uint8Array.from({ length: 16385 }, (_, i) => i);
  check(label + ' Base64 encode across chunks', pc.toBase64(long) === Buffer.from(long).toString('base64'));
  check(label + ' hex encode and decode', pc.toHex(values) === expected.toString('hex')
    && eq(pc.fromHex(expected.toString('hex').toUpperCase()), values));
  check(label + ' Base64 with whitespace', eq(pc.fromBase64(expected.toString('base64') + '\n'), values));
  check(label + ' Base64url without padding', eq(pc.fromBase64(expected.toString('base64url'), true), values));
  const refuses = (f) => { try { f(); return false; } catch { return true; } };
  check(label + ' reject invalid hex and Base64', ['0', 'ab!cd', '0x00'].every(s => refuses(() => pc.fromHex(s)))
    && ['YQ=', 'YR==', 'a', 'YWJj===', '-_8'].every(s => refuses(() => pc.fromBase64(s)))
    && refuses(() => pc.fromBase64('+/8=', true)));
}
checkCodecs('built-in');
const codecMethods = [[Uint8Array, 'fromHex'], [Uint8Array, 'fromBase64'], [Uint8Array.prototype, 'toHex'], [Uint8Array.prototype, 'toBase64']];
const descriptors = codecMethods.map(([obj, name]) => Object.getOwnPropertyDescriptor(obj, name));
try {
  for (const [obj, name] of codecMethods) delete obj[name];
  checkCodecs('fallback');
} finally {
  codecMethods.forEach(([obj, name], i) => {
    if (descriptors[i]) Object.defineProperty(obj, name, descriptors[i]);
  });
}

// SHA-256("abc") known-answer.
const sha = pc.toHex(pc.digest(pc.HASH.SHA256, pc.utf8('abc')));
check('SHA-256("abc")', sha === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', sha);

// SHA3-256 length + BLAKE3 sanity.
check('SHA3-256 len', pc.digest(pc.HASH.SHA3_256, pc.utf8('x')).length === 32);
check('BLAKE3 len', pc.digest(pc.HASH.BLAKE3, pc.utf8('x')).length === 32);

// AES-256-GCM round-trip.
const key = new Uint8Array(32); crypto.getRandomValues(key);
const nonce = new Uint8Array(12); crypto.getRandomValues(nonce);
const aad = pc.utf8('header');
const pt = pc.utf8('the quick brown fox');
const ctTag = pc.aeadEncrypt(pc.AEAD.AES256_GCM, key, nonce, aad, pt);
check('AES-256-GCM ct grows by tag', ctTag.length === pt.length + 16);
const back = pc.aeadDecrypt(pc.AEAD.AES256_GCM, key, nonce, aad, ctTag);
check('AES-256-GCM round-trip', eq(back, pt));
const empty = new ArrayBuffer(0);
const otherNonce = crypto.getRandomValues(new Uint8Array(12));
const tag = pc.aeadEncrypt(pc.AEAD.AES256_GCM, key.buffer, otherNonce.buffer, empty, empty);
check('empty AEAD inputs and buffer views', tag.length === 16
  && !pc.aeadDecrypt(pc.AEAD.AES256_GCM, key, otherNonce, empty, new DataView(tag.buffer)).length);
// tampering is rejected
let rejected = false;
try { const bad = ctTag.slice(); bad[0] ^= 1; pc.aeadDecrypt(pc.AEAD.AES256_GCM, key, nonce, aad, bad); }
catch { rejected = true; }
check('AES-256-GCM rejects tamper', rejected);

// ChaCha20-Poly1305 round-trip.
const c2 = pc.aeadEncrypt(pc.AEAD.CHACHA20_POLY1305, key, nonce, aad, pt);
check('ChaCha20-Poly1305 round-trip', eq(pc.aeadDecrypt(pc.AEAD.CHACHA20_POLY1305, key, nonce, aad, c2), pt));

// Ed25519 sign / verify.
const k = pc.ed25519();
const pub = k.publicPem();
const msg = pc.utf8('sign me');
const sig = k.sign(msg);
check('Ed25519 sig is 64 bytes', sig.length === 64);
check('Ed25519 verify ok', pc.ed25519Verify(pub, msg, sig) === true);
check('Ed25519 verify rejects wrong msg', pc.ed25519Verify(pub, pc.utf8('other'), sig) === false);
k.free();

// ML-KEM-768 encapsulate / decapsulate.
const kem = pc.mlkem(pc.MLKEM.K768);
const ek = kem.publicDer();
const { ct, ss } = pc.mlkemEncaps(pc.MLKEM.K768, ek);
const ss2 = kem.decaps(ct);
check('ML-KEM-768 shared secret is 32 bytes', ss.length === 32);
check('ML-KEM-768 secrets agree', eq(ss, ss2));
kem.free();

// ML-DSA-65 sign / verify.
const d = pc.mldsa(pc.MLDSA.D65);
const dpub = d.publicPem();
const dsig = d.sign(msg);
check('ML-DSA-65 verify ok', pc.mldsaVerify(pc.MLDSA.D65, dpub, msg, dsig) === true);
check('ML-DSA-65 verify rejects wrong msg', pc.mldsaVerify(pc.MLDSA.D65, dpub, pc.utf8('other'), dsig) === false);
d.free();

// Supported-hash probe + streaming multi-hash matches one-shot digest.
const supp = pc.supportedHashes();
check('supported hashes probe (>= 15 algos)', supp.length >= 15, `${supp.length}`);
const mh = pc.multiHash([{ id: pc.HASH.SHA256, name: 'SHA-256' }, { id: pc.HASH.BLAKE3, name: 'BLAKE3' }]);
mh.updateChunk(pc.utf8('ab'));
mh.updateChunk(pc.utf8('c'));
const res = mh.finish();
const sha256 = res.find((r) => r.name === 'SHA-256');
check('streaming multi-hash == one-shot SHA-256("abc")',
  sha256.hex === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');

const boundary = Uint8Array.from({ length: 2 * 65536 + 33 }, (_, i) => i & 0xff);
const group = supp.filter((h) => [pc.HASH.SHA256, pc.HASH.BLAKE3].includes(h.id));
for (const part of [boundary.buffer, new DataView(boundary.buffer, 3, 65539), new Uint16Array(boundary.buffer, 2, 33000)]) {
  const exact = Buffer.from(part.buffer || part, part.byteOffset || 0, part.byteLength);
  const hex = createHash('sha256').update(exact).digest('hex');
  const stream = pc.multiHash(group);
  stream.updateChunk(part);
  check(part.constructor.name + ' uses the exact byte range',
    stream.finish()[0].hex === hex && pc.toHex(pc.digest(pc.HASH.SHA256, part)) === hex
    && pc.toHex(part) === exact.toString('hex') && pc.toBase64(part) === exact.toString('base64'));
}
const left = pc.multiHash(group);
const right = pc.multiHash(group);
left.updateChunk(boundary.subarray(0, 17));
right.updateChunk(boundary.subarray(0, 65536));
left.updateChunk(new Uint8Array(0));
left.updateChunk(boundary.subarray(17));
right.updateChunk(boundary.subarray(65536));
const expected = group.map((h) => pc.toHex(pc.digest(h.id, boundary)));
for (const stream of [left, right]) {
  const values = stream.finish();
  check('independent streams across scratch-buffer boundaries',
    values.length === 2 && values.every((row, index) => row.hex === expected[index]));
}
check('empty file', pc.multiHash(group).finish()[0].hex ===
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');

const { hashStream } = await import('../src/lib/hashStream.js');
const progress = [];
const fileRows = await hashStream(new Blob([boundary, boundary]), group, (ratio) => progress.push(ratio));
check('blob stream reports bounded progress and hashes all bytes',
  progress.length > 0 && progress.length <= 101 && progress.at(-1) === 1
  && fileRows[0].hex === createHash('sha256').update(boundary).update(boundary).digest('hex'));

const abandoned = pc.multiHash(supp);
abandoned.updateChunk(pc.utf8('some data'));
abandoned.dispose();
abandoned.dispose();
mh.dispose();
for (const stream of [abandoned, mh]) {
  let errors = 0;
  try { stream.finish(); } catch { errors++; }
  try { stream.updateChunk(pc.utf8('x')); } catch { errors++; }
  check('closed hash streams cannot reuse freed handles', errors === 2);
}
let invalid = false;
try { pc.multiHash([supp[0], { id: -1, name: 'invalid' }]); } catch { invalid = true; }
check('multi-hash reports initialization failures', invalid);

// Key generation across algorithms.
for (const [kind, param] of [['ed25519', 0], ['ecdsa', 1], ['mldsa', 2], ['slhdsa', 1], ['sm2', 0]]) {
  const { priv, pub } = pc.generatePem(kind, param);
  check(`${kind} keygen -> PEM`, /-----BEGIN .*PRIVATE KEY-----/.test(priv) && /-----BEGIN PUBLIC KEY-----/.test(pub));
}

// Exercise a second instance with the compiled module a worker receives.
const workerPc = await import('../src/lib/purecrypto.js?worker');
await workerPc.load(structuredClone(pc.compiledModule));
const generated = workerPc.generatePem('ecdsa', 1, { cn: 'worker.example', sans: ['::1'] });
const request = pc.inspectCsr(generated.csr);
check('worker reuses compiled wasm and the generated CSR matches its private key', downloads === 2
  && request.info.subject.cn === 'worker.example'
  && eq(request.spki, createPublicKey(generated.priv).export({ type: 'spki', format: 'der' })));
const manyNames = Array.from({ length: 200 }, (_, i) => 'host-' + i + '.example.com');
const large = pc.generatePem('ed25519', 0, { cn: 'many.example', sans: manyNames });
check('growing output buffers preserve a large request', large.csr.length > 4096
  && pc.inspectCsr(large.csr).pem === large.csr);

// CSR generation for ed25519 / ec, and a load-your-own-key round-trip.
for (const [kind, param, csr] of [['ed25519', 0, 'ed25519'], ['ecdsa', 2, 'ec']]) {
  const k = pc.generateKey(kind, param);
  const csrPem = pc.csrPem(csr, k.handle, 'example.com', [
    'example.com', 'www.example.com', '::1', 'IP:192.0.2.1', 'email:user@example.org', 'URI:urn:example:service',
  ]);
  check(`${kind} CSR PEM`, /-----BEGIN CERTIFICATE REQUEST-----/.test(csrPem));
  const inspected = pc.inspectCsr(csrPem);
  const expectedKey = createPublicKey(k.publicPem()).export({ type: 'spki', format: 'der' });
  check(kind + ' CSR signature and SPKI', inspected.info.subject.cn === 'example.com' && eq(inspected.spki, expectedKey)
    && inspected.info.spki_pin === 'sha256//' + createHash('sha256').update(expectedKey).digest('base64'));
  check(kind + ' CSR DER round trip', pc.inspectCsr(inspected.der.buffer).pem === csrPem);
  inspected.der[inspected.der.length - 1] ^= 1;
  let refused = false;
  try { pc.inspectCsr(inspected.der); } catch { refused = true; }
  check(kind + ' CSR invalid signature is rejected', refused);
  let badName = false;
  try { pc.csrPem(csr, k.handle, 'example.com', ['IP:bad']); } catch (e) { badName = e.status === -3; }
  check(kind + ' CSR invalid IP is rejected', badName);
  // reload the private key from its PEM and sign a CSR with it
  const reloaded = pc.loadPrivatePem(csr, k.privatePem());
  const csr2 = pc.csrPem(csr, reloaded.handle, 'example.com', []);
  check(`${kind} CSR from reloaded key`, /-----BEGIN CERTIFICATE REQUEST-----/.test(csr2));
  reloaded.free();
  k.free();
}

// The names a request asks for are its alternative names, whatever the
// common name suggests. Everything it asks for has to be reported.
const mismatch = pc.inspectCsr(pc.generatePem('ecdsa', 1, {
  cn: 'a.example', sans: ['b.example', 'IP:192.0.2.1', 'email:ops@b.example', 'URI:urn:b'],
}).csr);
check('CSR names that differ from the common name are listed', mismatch.info.subject.cn === 'a.example'
  && JSON.stringify(mismatch.info.sans) === JSON.stringify([
    { type: 'dns', value: 'b.example' }, { type: 'ip', value: '192.0.2.1' },
    { type: 'email', value: 'ops@b.example' }, { type: 'uri', value: 'urn:b' },
  ]));
check('CSR key type', mismatch.info.key.algorithm === 'ECDSA' && mismatch.info.key.curve === 'P-256');
// An openssl-generated request for a CA certificate.
const asked = pc.inspectCsr(readFileSync(path.join(here, 'testcsr.pem'), 'utf8')).info;
check('CSR subject attributes in order', asked.subject_attributes.map((a) => `${a.name}=${a.value}`).join()
  === 'C=JP,L=Tokyo,O=Example <b>Corp</b>,CN=intranet.example');
check('CSR alternative names, CA flag and path length', asked.is_ca === true && asked.path_len === 0
  && asked.sans.map((n) => n.value).join() === 'login.victim.example,*.victim.example,192.0.2.1');
check('CSR extensions and other attributes', asked.extensions.map((e) => `${e.name}:${e.critical}`).join()
  === 'subjectAltName:false,basicConstraints:true,keyUsage:true'
  && asked.other_attributes.map((a) => a.name).join() === 'challengePassword');
// A subject or a name that cannot be reported must not pass for an absent one.
for (const [label, text, tag, message] of [
  ['an undecodable subject', 'a.example', 0x04, 'Could not decode the subject'],
  ['an unsupported name type', 'urn:b', 0xa0, 'type of alternative name'],
]) {
  const der = Buffer.from(mismatch.der);
  der[der.indexOf(text) - 2] = tag; // the tag precedes a one-byte length
  let error = '';
  try { pc.inspectCsr(der); } catch (e) { error = e.message; }
  check('CSR with ' + label + ' is refused', error.includes(message), error);
}

// Key material does not linger in the byte copies handed through JS.
const decoded = [];
const { decode } = TextDecoder.prototype;
TextDecoder.prototype.decode = function (bytes) { decoded.push(bytes); return decode.call(this, bytes); };
let secretPem;
try { secretPem = pc.generatePem('ed25519', 0).priv; } finally { TextDecoder.prototype.decode = decode; }
check('private-key PEM bytes are zeroed once decoded', /PRIVATE KEY/.test(secretPem)
  && decoded.some((b) => b.length === secretPem.length && b.every((x) => x === 0)));
const encoded = [];
const { encode } = TextEncoder.prototype;
TextEncoder.prototype.encode = function (text) { const b = encode.call(this, text); encoded.push(b); return b; };
try { pc.loadPrivatePem('ed25519', secretPem).free(); } finally { TextEncoder.prototype.encode = encode; }
check('supplied private-key bytes are zeroed once loaded', encoded.length === 1
  && encoded[0].length === secretPem.length && encoded[0].every((x) => x === 0));

// X.509 analyzer: parse a real (openssl-generated) cert fixture, inspect it.
const certPem = readFileSync(path.join(here, 'testcert.pem'), 'utf8');
const info = pc.analyzeCert(certPem);
check('analyze: subject CN + O + C', info.subject?.cn === 'analyzer.example'
  && info.subject?.o === 'purecrypto demo' && info.subject?.c === 'US');
check('analyze: self-signed detected', info.self_signed === true);
check('analyze: key is ECDSA P-256', info.key?.algorithm === 'ECDSA' && info.key?.curve === 'P-256');
check('analyze: SANs (DNS + IP)', info.sans_dns?.includes('analyzer.example') && info.sans_ip?.includes('192.0.2.10'));
check('analyze: keyUsage = digitalSignature|keyEncipherment', info.key_usage === 160);
check('analyze: EKU serverAuth + clientAuth', info.eku?.includes('1.3.6.1.5.5.7.3.1') && info.eku?.includes('1.3.6.1.5.5.7.3.2'));
check('analyze: SHA-256 fingerprint', /^[0-9a-f]{64}$/.test(info.fingerprints?.sha256 || ''));
check('analyze: validity window', info.not_before > 0 && info.not_after > info.not_before);
const reference = new X509Certificate(certPem);
const referenceSpki = reference.publicKey.export({ type: 'spki', format: 'der' });
const pin = 'sha256//' + createHash('sha256').update(referenceSpki).digest('base64');
check('analyze: SPKI pin matches Node', info.spki_pin === pin);
check('analyze: boolean CA and self-issued flags', info.is_ca === true && info.self_issued === true);
const leafPem = readFileSync(path.join(here, 'testleaf.pem'), 'utf8');
const bundlePem = [certPem, leafPem].join('\n').replaceAll('\n', '\r\n');
const bundle = pc.analyzeCertificates(pc.utf8('preamble\r\n' + bundlePem));
check('analyze: bundle order and CA flags', bundle.length === 2
  && bundle[0].info.is_ca && bundle[1].info.is_ca === false && bundle[1].info.subject.cn === 'bundle.example');
check('analyze: exact DER, SPKI and canonical PEM', eq(bundle[0].der, reference.raw)
  && eq(bundle[0].spki, referenceSpki) && bundle[0].pem.trim() === certPem.trim());
const leaf = pc.analyzeCertificates(new DataView(bundle[1].der.buffer))[0];
check('analyze: DER file, URI and email names', leaf.info.sans_uri[0] === 'https://bundle.example/profile'
  && leaf.info.sans_email[0] === 'ops@bundle.example');
check('analyze: DNS, IPv4 and IPv6 reference names', pc.certificateMatchesHost(certPem, 'ANALYZER.example')
  && pc.certificateMatchesHost(reference.raw, '192.0.2.10')
  && pc.certificateMatchesHost(leaf.der, '2001:db8::1')
  && !pc.certificateMatchesHost(leaf.der, '192.0.2.10')
  && !pc.certificateMatchesHost(certPem, 'wrong.example'));
for (const [label, suffix] of [['truncated', '-----BEGIN CERTIFICATE-----'],
  ['nested', '-----BEGIN CERTIFICATE-----\n' + leafPem], ['unpaired', '-----END CERTIFICATE-----'],
  ['malformed', '-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----']]) {
  let rejected = false;
  try { pc.analyzeCertificates(certPem + '\n' + suffix); } catch { rejected = true; }
  check('analyze: rejects ' + label + ' bundle', rejected);
}

// Garbage input is rejected, not crashed.
let certRejected = false;
try { pc.analyzeCert('-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----'); } catch { certRejected = true; }
check('analyze: rejects malformed cert', certRejected);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
