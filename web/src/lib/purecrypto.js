// Thin, dependency-free bridge over the purecrypto C ABI compiled to
// WebAssembly (the `ffi` feature, built as a `cdylib`). Every function here
// marshals bytes through the module's linear memory using the exported
// `pc_malloc` / `pc_free` allocator, then calls a `pc_*` entry point.
//
// The whole surface is real cryptography executing in the browser — no shims,
// no polyfills. Entropy is drawn from the host's CSPRNG via the imported
// `purecrypto.random_get`, wired to `crypto.getRandomValues` below.

let wasm = null; // instance.exports once initialized

// Views must be re-read after any call that may have grown linear memory
// (growth detaches existing ArrayBuffers), so these are always fresh.
const u8 = () => new Uint8Array(wasm.memory.buffer);
const dv = () => new DataView(wasm.memory.buffer);

// PcStatus (src/ffi/common.rs)
const OK = 0;
const BUFFER_TOO_SMALL = -2;
const STATUS = {
  '-1': 'null pointer',
  '-2': 'buffer too small',
  '-3': 'bad encoding',
  '-4': 'verification failed',
  '-5': 'unsupported',
  '-6': 'internal error',
  '-7': 'want read',
  '-8': 'want write',
  '-9': 'want handshake',
  '-10': 'closed',
  '-11': 'TLS alert',
  '-12': 'bad config',
  '-13': 'private key does not match certificate',
};

export class PcError extends Error {
  constructor(status) {
    super(`purecrypto: ${STATUS[status] || 'error'} (${status})`);
    this.status = status;
  }
}

// wasm32 pointers arrive as i32, so anything at or above 2 GiB comes back
// negative. Normalize to an unsigned offset before it is ever used to index
// or slice linear memory.
const addr = (ptr) => ptr >>> 0;

function malloc(size) {
  // wasm32 takes a 32-bit size. Never truncate an oversized JS buffer.
  if (!Number.isSafeInteger(size) || size < 0 || size > 0x7fffffff) {
    throw new RangeError('Invalid WebAssembly allocation size');
  }
  const p = wasm.pc_malloc(size || 1);
  if (!p) throw new Error('purecrypto: out of memory');
  return addr(p);
}
const free = (ptr, size) => wasm.pc_free(ptr, size || 1);

// Zero `len` bytes of linear memory at `ptr`. Every buffer holding key
// material, a plaintext, a shared secret, or a private-key PEM goes through
// this before pc_free: the allocator reuses the chunk, and anything left in
// it stays readable to later code (and to a heap snapshot) for the lifetime
// of the page. Best-effort by nature — wasm linear memory cannot be locked
// or protected — but it closes the window that costs nothing to close.
function wipe(ptr, len) {
  if (!len) return;
  const p = addr(ptr);
  u8().fill(0, p, p + len);
}

// wipe + free, for any allocation that held a secret.
function freeSecret(ptr, len) {
  wipe(ptr, len);
  free(ptr, len);
}

// DataView and ArrayBuffer have no .length, and wider typed arrays count
// elements. Always pass the exact byte range to the C ABI.
function asBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  if (input instanceof ArrayBuffer || Array.isArray(input)) return new Uint8Array(input);
  throw new TypeError('Expected a byte array, ArrayBuffer or view.');
}

// Copy bytes into a fresh linear-memory allocation; returns [ptr, len].
function put(input) {
  const bytes = asBytes(input);
  const len = bytes.length;
  const ptr = malloc(len);
  u8().set(bytes, ptr);
  return [ptr, len];
}

// Validate all inputs before allocating. A single block keeps the byte
// slices disjoint and makes cleanup unconditional if a later step fails.
// Put sensitive arguments first so a single wipe can cover all of them.
function withInputs(inputs, call, secretCount = 0) {
  let len = 0;
  let secretBytes = 0;
  for (let i = 0; i < inputs.length; i++) {
    inputs[i] = asBytes(inputs[i]);
    len += inputs[i].length;
    if (i < secretCount) secretBytes = len;
  }
  const ptr = malloc(len);
  try {
    const memory = u8();
    const args = new Array(inputs.length * 2);
    let offset = ptr;
    for (let i = 0; i < inputs.length; i++) {
      const bytes = inputs[i];
      memory.set(bytes, offset);
      args[2 * i] = offset;
      args[2 * i + 1] = bytes.length;
      offset += bytes.length;
    }
    return call(...args);
  } finally {
    if (secretBytes) wipe(ptr, secretBytes);
    free(ptr, len);
  }
}

// Call an out-buffer entry point following the capacity-in / length-out
// convention. `call(outPtr, lenPtr)` returns a PcStatus; on BufferTooSmall we
// grow to the required size and retry once. Returns a copy of the output.
//
// Pass `secret = true` whenever the output is key material (a private-key
// PEM, a recovered plaintext, a shared secret): the linear-memory buffer is
// then zeroed before it goes back to the allocator, including on the
// grow-and-retry path, where a too-small buffer may already hold a partial
// copy of the secret.
function withOutput(cap, call, secret = false) {
  for (let attempt = 0; ; attempt++) {
    const capacity = cap;
    // The leading wasm32 size_t is aligned by pc_malloc. All output
    // buffers are byte slices, so they can follow it immediately.
    const lenPtr = malloc(4 + capacity);
    const outPtr = lenPtr + 4;
    try {
      dv().setUint32(lenPtr, capacity, true);
      const status = call(outPtr, lenPtr);
      const need = dv().getUint32(lenPtr, true);
      if (status === BUFFER_TOO_SMALL) {
        if (attempt || need <= capacity) throw new PcError(status);
        cap = need;
      } else {
        if (status !== OK) throw new PcError(status);
        if (need > capacity) throw new Error('purecrypto: output length exceeds capacity');
        return u8().slice(outPtr, outPtr + need);
      }
    } finally {
      if (secret) wipe(outPtr, capacity);
      free(lenPtr, 4 + capacity);
    }
  }
}

// ---- lifecycle -----------------------------------------------------------

let loading = null;

// Workers can reuse the compiled module. Each gets its own instance and
// linear memory, and there is no second network request.
export let compiledModule = null;

async function instantiate(source, imports) {
  if (source instanceof WebAssembly.Module) {
    return { module: source, instance: await WebAssembly.instantiate(source, imports) };
  }
  const response = await fetch(source);
  if (response.ok === false) throw new Error(`Failed to fetch WebAssembly (HTTP ${response.status})`);
  // Streaming can compile during the download. Other MIME types (e.g.
  // static hosts serving octet-stream) need the buffered API.
  if (WebAssembly.instantiateStreaming
      && response.headers?.get('content-type')?.toLowerCase() === 'application/wasm') {
    return WebAssembly.instantiateStreaming(response, imports);
  }
  return WebAssembly.instantiate(await response.arrayBuffer(), imports);
}

/** Initialize from a URL or a previously compiled WebAssembly.Module. */
export function load(source) {
  if (wasm) return Promise.resolve();
  if (loading) return loading;
  const imports = {
    purecrypto: {
      // The crate's entropy backend for wasm32-unknown-unknown: fill `len`
      // bytes at `ptr` from the host CSPRNG. getRandomValues caps at 65536
      // bytes per call, so chunk larger draws.
      //
      // Fail closed, never throw: the Rust side (src/rng/wasm.rs) pre-poisons
      // the buffer and traps if it comes back unchanged, so on any host
      // failure (non-secure context, quota) we leave linear memory untouched
      // and return. Throwing instead would unwind a JS exception through the
      // wasm frames — past the crate's `guard` panic boundary — and a partial
      // fill would defeat the sentinel check, hence the draw goes into a
      // scratch buffer and is copied in only once it is complete.
      random_get(ptr, len) {
        const tmp = new Uint8Array(len);
        try {
          for (let off = 0; off < len; off += 65536) {
            crypto.getRandomValues(tmp.subarray(off, Math.min(off + 65536, len)));
          }
        } catch (e) {
          console.error('purecrypto.random_get: host CSPRNG unavailable', e);
          return;
        }
        new Uint8Array(wasm.memory.buffer, ptr, len).set(tmp);
        tmp.fill(0); // may be the seed of a private key
      },
    },
  };
  loading = instantiate(source, imports)
    .then(({ instance, module }) => {
      wasm = instance.exports;
      compiledModule = module;
    })
    .finally(() => {
      loading = null;
    });
  return loading;
}

export const ready = () => wasm !== null;

// ---- helpers -------------------------------------------------------------

const enc = new TextEncoder();
const dec = new TextDecoder();
export const utf8 = (s) => enc.encode(s);
export const fromUtf8 = (b) => dec.decode(b);

// Decode a secret's UTF-8 bytes (a private-key PEM) and zero them. The
// string itself is immutable: callers drop it as soon as they can.
function secretText(bytes) {
  try {
    return fromUtf8(bytes);
  } finally {
    bytes.fill(0);
  }
}

const hexByte = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));
export function toHex(input) {
  const bytes = asBytes(input);
  if (typeof bytes.toHex === 'function') return bytes.toHex();
  let hex = '';
  for (const b of bytes) hex += hexByte[b];
  return hex;
}

// Let users group bytes with spaces or line breaks. Never drop a typo
// and silently compute the digest of a different input.
export function fromHex(s) {
  const clean = s.replace(/\s+/g, '');
  if (/[^0-9a-f]/i.test(clean)) throw new Error('Use only hexadecimal digits and whitespace.');
  if (clean.length % 2) throw new Error('Hex input needs two digits per byte.');
  if (Uint8Array.fromHex) return Uint8Array.fromHex(clean);
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function toBase64(input) {
  const bytes = asBytes(input);
  if (typeof bytes.toBase64 === 'function') return bytes.toBase64();
  let binary = '';
  for (let i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return btoa(binary);
}

export function fromBase64(s, url = false) {
  const clean = s.replace(/\s+/g, '');
  const invalid = () => new Error('Invalid ' + (url ? 'Base64url' : 'Base64') + ' input or padding.');
  if (url && /[+/]/.test(clean)) throw invalid();
  let b64 = url ? clean.replace(/-/g, '+').replace(/_/g, '/') : clean;
  // Accept omitted padding, but reject partial padding and nonzero tail bits.
  if (!b64.includes('=')) b64 = b64.padEnd(Math.ceil(b64.length / 4) * 4, '=');
  if (b64.length % 4) throw invalid();
  try {
    if (Uint8Array.fromBase64) return Uint8Array.fromBase64(b64, { lastChunkHandling: 'strict' });
    const bin = atob(b64);
    if (btoa(bin) !== b64) throw invalid();
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    throw invalid();
  }
}

// Strip a PEM envelope to its raw DER bytes.
function pemToDer(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ---- algorithm ids (mirror src/ffi/*.rs) --------------------------------

export const HASH = {
  SHA256: 2, SHA384: 3, SHA512: 4, SHA3_256: 8, SHA3_512: 10,
  KECCAK256: 11, BLAKE2B512: 13, BLAKE3: 15,
};
export const AEAD = { AES128_GCM: 1, AES256_GCM: 2, CHACHA20_POLY1305: 3, XCHACHA20_POLY1305: 10 };
export const MLKEM = { K512: 1, K768: 2, K1024: 3 };
export const MLDSA = { D44: 1, D65: 2, D87: 3 };

// ---- hashing -------------------------------------------------------------

export function digest(alg, data) {
  const [dp, dl] = put(data);
  try {
    return withOutput(64, (o, l) => wasm.pc_digest(alg, dp, dl, o, l));
  } finally {
    free(dp, dl);
  }
}

// ---- AEAD ----------------------------------------------------------------

export function aeadEncrypt(alg, key, nonce, aad, pt) {
  return withInputs([key, pt, nonce, aad], (kp, kl, pp, pl, np, nl, ap, al) =>
    withOutput(pl + 16, (o, l) =>
      wasm.pc_aead_encrypt(alg, kp, kl, np, nl, ap, al, pp, pl, o, l)), 2);
}

export function aeadDecrypt(alg, key, nonce, aad, ctAndTag) {
  // Both the input key and the recovered plaintext need wiping.
  return withInputs([key, nonce, aad, ctAndTag], (kp, kl, np, nl, ap, al, cp, cl) =>
    withOutput(Math.max(cl - 16, 1), (o, l) =>
      wasm.pc_aead_decrypt(alg, kp, kl, np, nl, ap, al, cp, cl, o, l), true), 1);
}

// ---- Ed25519 (generate / sign / verify) ----------------------------------

export function ed25519() {
  const h = wasm.pc_ed25519_generate();
  if (!h) throw new Error('purecrypto: Ed25519 keygen failed');
  return {
    publicPem: () => fromUtf8(withOutput(256, (o, l) => wasm.pc_ed25519_public_to_pem(h, o, l))),
    privatePem: () =>
      secretText(withOutput(256, (o, l) => wasm.pc_ed25519_private_to_pem(h, o, l), true)),
    sign(msg) {
      const [mp, ml] = put(msg);
      try { return withOutput(64, (o, l) => wasm.pc_ed25519_sign(h, mp, ml, o, l)); }
      finally { free(mp, ml); }
    },
    free: () => wasm.pc_ed25519_free(h),
  };
}

export function ed25519Verify(publicPem, msg, sig) {
  return withInputs([pemToDer(publicPem), msg, sig], (sp, sl, mp, ml, gp, gl) =>
    wasm.pc_ed25519_verify(sp, sl, mp, ml, gp, gl) === OK);
}

// ---- ML-KEM (post-quantum KEM) -------------------------------------------

export function mlkem(set) {
  const h = wasm.pc_mlkem_generate(set);
  if (!h) throw new Error('purecrypto: ML-KEM keygen failed');
  return {
    publicDer: () => withOutput(1600, (o, l) => wasm.pc_mlkem_public_to_der(h, o, l)),
    // Decapsulate a ciphertext to the 32-byte shared secret.
    decaps(ct) {
      const [cp, cl] = put(ct);
      let ssPtr;
      try {
        ssPtr = malloc(32);
        const st = wasm.pc_mlkem_decaps(h, cp, cl, ssPtr);
        if (st !== OK) throw new PcError(st);
        return u8().slice(ssPtr, ssPtr + 32);
      } finally {
        free(cp, cl);
        if (ssPtr) freeSecret(ssPtr, 32);
      }
    },
    free: () => wasm.pc_mlkem_free(h),
  };
}

// Encapsulate to a public key (DER); returns { ct, ss } (ss is 32 bytes).
export function mlkemEncaps(set, ekDer) {
  const [ep, el] = put(ekDer);
  let ssPtr;
  try {
    ssPtr = malloc(32);
    const ct = withOutput(1600, (o, l) => wasm.pc_mlkem_encaps(set, ep, el, o, l, ssPtr));
    const ss = u8().slice(ssPtr, ssPtr + 32);
    return { ct, ss };
  } finally {
    free(ep, el);
    if (ssPtr) freeSecret(ssPtr, 32);
  }
}

// ---- ML-DSA (post-quantum signature) -------------------------------------

export function mldsa(set) {
  const h = wasm.pc_mldsa_generate(set);
  if (!h) throw new Error('purecrypto: ML-DSA keygen failed');
  return {
    set,
    publicPem: () => fromUtf8(withOutput(3072, (o, l) => wasm.pc_mldsa_public_to_pem(h, o, l))),
    sign(msg) {
      const [mp, ml] = put(msg);
      try { return withOutput(5000, (o, l) => wasm.pc_mldsa_sign(h, mp, ml, o, l)); }
      finally { free(mp, ml); }
    },
    free: () => wasm.pc_mldsa_free(h),
  };
}

export function mldsaVerify(set, publicPem, msg, sig) {
  return withInputs([pemToDer(publicPem), msg, sig], (sp, sl, mp, ml, gp, gl) =>
    wasm.pc_mldsa_verify(set, sp, sl, mp, ml, gp, gl) === OK);
}

// ---- full hash catalogue (mirrors src/ffi/hash.rs `id`) -------------------

export const HASHES = [
  { id: 2, name: 'SHA-256' }, { id: 3, name: 'SHA-384' }, { id: 4, name: 'SHA-512' },
  { id: 5, name: 'SHA-512/224' }, { id: 6, name: 'SHA-512/256' },
  { id: 7, name: 'SHA3-224' }, { id: 8, name: 'SHA3-256' }, { id: 9, name: 'SHA3-384' },
  { id: 10, name: 'SHA3-512' }, { id: 11, name: 'Keccak-256' },
  { id: 12, name: 'BLAKE2b-256' }, { id: 13, name: 'BLAKE2b-512' }, { id: 14, name: 'BLAKE2s-256' },
  { id: 15, name: 'BLAKE3' }, { id: 16, name: 'SM3' }, { id: 1, name: 'SHA-224' },
  { id: 17, name: 'SHA-1' }, { id: 18, name: 'MD5' }, { id: 19, name: 'RIPEMD-160' },
  { id: 20, name: 'Ascon-Hash256' }, { id: 21, name: 'MD2' }, { id: 22, name: 'Whirlpool' },
  { id: 23, name: 'Streebog-256' }, { id: 24, name: 'Streebog-512' },
];

// The subset actually wired in the ffi build (probe once).
let _supported = null;
export function supportedHashes() {
  if (_supported) return _supported;
  _supported = HASHES.filter((h) => {
    const p = wasm.pc_hash_new(h.id);
    if (!p) return false;
    wasm.pc_hash_free(p);
    return true;
  });
  return _supported;
}

// ---- streaming multi-hash (one pass over the input) ----------------------

// Hash a stream of chunks under every algorithm in `algs` simultaneously,
// copying each chunk into linear memory once. finish() releases the
// contexts. Call dispose() when abandoning a stream before completion.
export function multiHash(algs) {
  const hs = [];
  // Allocate lazily, share one scratch area across algorithms and calls,
  // and split oversized browser chunks to keep linear memory bounded.
  const capacity = 64 * 1024;
  let scratch;
  let closed = false;
  function dispose() {
    if (closed) return;
    closed = true;
    if (scratch) freeSecret(scratch, capacity);
    for (const { h } of hs) wasm.pc_hash_free(h);
  }
  try {
    for (const a of algs) {
      const h = wasm.pc_hash_new(a.id);
      if (!h) throw new Error(`Cannot initialize ${a.name}`);
      hs.push({ a, h });
    }
  } catch (e) {
    dispose();
    throw e;
  }
  return {
    dispose,
    updateChunk(chunk) {
      if (closed) throw new Error('Hash stream closed');
      try {
        const bytes = asBytes(chunk);
        if (!bytes.length) return;
        scratch ??= malloc(capacity);
        for (let offset = 0; offset < bytes.length; offset += capacity) {
          const part = bytes.length <= capacity ? bytes : bytes.subarray(offset, offset + capacity);
          // A hash update may grow memory and invalidate the previous view.
          u8().set(part, scratch);
          for (const { h } of hs) {
            const status = wasm.pc_hash_update(h, scratch, part.length);
            if (status !== OK) throw new PcError(status);
          }
        }
      } catch (e) {
        dispose();
        throw e;
      }
    },
    finish() {
      if (closed) throw new Error('Hash stream closed');
      try {
        return hs.map(({ a, h }) => {
          const digest = withOutput(64, (o, l) => wasm.pc_hash_finish(h, o, l));
          return { name: a.name, hex: toHex(digest), bits: digest.length * 8 };
        });
      } finally {
        dispose();
      }
    },
  };
}

// ---- key generation ------------------------------------------------------

// Each entry: how to generate + serialize a private key, and whether the ffi
// can build a CSR for it (rsa / ec / ed25519 have PEM CSR wrappers).
const KEY_IMPL = {
  ed25519: { gen: () => wasm.pc_ed25519_generate(), pr: (h, o, l) => wasm.pc_ed25519_private_to_pem(h, o, l), pu: (h, o, l) => wasm.pc_ed25519_public_to_pem(h, o, l), fr: (h) => wasm.pc_ed25519_free(h), csr: 'ed25519' },
  ed448: { gen: () => wasm.pc_ed448_generate(), pr: (h, o, l) => wasm.pc_ed448_private_to_pem(h, o, l), pu: (h, o, l) => wasm.pc_ed448_public_to_pem(h, o, l), fr: (h) => wasm.pc_ed448_free(h), csr: null },
  ecdsa: { gen: (p) => wasm.pc_ec_generate(p), pr: (h, o, l) => wasm.pc_ec_private_to_pem(h, o, l), pu: (h, o, l) => wasm.pc_ec_public_to_pem(h, o, l), fr: (h) => wasm.pc_ec_free(h), csr: 'ec' },
  rsa: { gen: (p) => wasm.pc_rsa_generate(p), pr: (h, o, l) => wasm.pc_rsa_private_to_pem(h, o, l), pu: (h, o, l) => wasm.pc_rsa_public_to_pem(h, o, l), fr: (h) => wasm.pc_rsa_free(h), csr: 'rsa' },
  mldsa: { gen: (p) => wasm.pc_mldsa_generate(p), pr: (h, o, l) => wasm.pc_mldsa_private_to_pem(h, o, l), pu: (h, o, l) => wasm.pc_mldsa_public_to_pem(h, o, l), fr: (h) => wasm.pc_mldsa_free(h), csr: null },
  slhdsa: { gen: (p) => wasm.pc_slhdsa_generate(p), pr: (h, o, l) => wasm.pc_slhdsa_private_to_pem(h, o, l), pu: (h, o, l) => wasm.pc_slhdsa_public_to_pem(h, o, l), fr: (h) => wasm.pc_slhdsa_free(h), csr: null },
  sm2: { gen: () => wasm.pc_sm2_generate(), pr: (h, o, l) => wasm.pc_sm2_private_to_pem(h, o, l), pu: (h, o, l) => wasm.pc_sm2_public_to_pem(h, o, l), fr: (h) => wasm.pc_sm2_free(h), csr: null },
};

// Generate a private key. `kind` keys KEY_IMPL; `param` is the curve/bits/set.
export function generateKey(kind, param = 0) {
  const impl = KEY_IMPL[kind];
  if (!impl) throw new Error(`unknown key kind: ${kind}`);
  const h = impl.gen(param | 0);
  if (!h) throw new Error(`${kind} key generation failed`);
  return {
    kind,
    csrType: impl.csr,
    handle: h,
    // The private-key PEM is the one output that must not be left lying in
    // linear memory, or in the byte copy, after it has been handed to JS.
    privatePem: () => secretText(withOutput(6144, (o, l) => impl.pr(h, o, l), true)),
    publicPem: () => fromUtf8(withOutput(6144, (o, l) => impl.pu(h, o, l))),
    free: () => impl.fr(h),
  };
}

// Serialize generated keys before crossing a worker boundary. The handle
// belongs to this instance and must be released even when an export fails.
export function generatePem(kind, param, request) {
  const key = generateKey(kind, param);
  try {
    if (request) {
      const csr = csrPem(key.csrType, key.handle, request.cn, request.sans);
      return { csr, priv: key.privatePem() };
    }
    return { pub: key.publicPem(), priv: key.privatePem() };
  } finally {
    key.free();
  }
}

// Load a private key PEM into a handle for CSR signing (rsa / ec / ed25519).
const FROM_PEM = {
  rsa: (p, l) => wasm.pc_rsa_from_pem(p, l),
  ec: (p, l) => wasm.pc_ec_from_pem(p, l),
  ed25519: (p, l) => wasm.pc_ed25519_from_pem(p, l),
};
const FREE_BY = {
  rsa: (h) => wasm.pc_rsa_free(h),
  ec: (h) => wasm.pc_ec_free(h),
  ed25519: (h) => wasm.pc_ed25519_free(h),
};
export function loadPrivatePem(csrType, pem) {
  const bytes = utf8(pem);
  let p, l;
  try {
    [p, l] = put(bytes);
  } finally {
    bytes.fill(0);
  }
  try {
    const h = FROM_PEM[csrType](p, l);
    if (!h) throw new Error(`could not parse a ${csrType} private key from that PEM`);
    return { handle: h, free: () => FREE_BY[csrType](h) };
  } finally {
    // `p` holds a private-key PEM: zero it before the allocator reuses it.
    freeSecret(p, l);
  }
}

// ---- CSR (PKCS#10) -------------------------------------------------------

const CSR_FN = {
  rsa: (h, cp, cl, sp, sl, o, ol) => wasm.pc_csr_create_rsa_pem(h, cp, cl, sp, sl, o, ol),
  ec: (h, cp, cl, sp, sl, o, ol) => wasm.pc_csr_create_ec_pem(h, cp, cl, sp, sl, o, ol),
  ed25519: (h, cp, cl, sp, sl, o, ol) => wasm.pc_csr_create_ed25519_pem(h, cp, cl, sp, sl, o, ol),
};
export function csrPem(csrType, handle, cn, sans = []) {
  return withInputs([utf8(cn), utf8(sans.join('\n'))], (cp, cl, sp, sl) =>
    fromUtf8(withOutput(4096, (o, l) => CSR_FN[csrType](handle, cp, cl, sp, sl, o, l))));
}

// Everything the request asks for, as JSON (see pc_csr_analyze). A request
// that cannot be reported in full is refused: what this leaves out is what
// the person checking the request would never know about.
function analyzeCsr(request) {
  try {
    return JSON.parse(fromUtf8(withOutput(4096, (o, l) => wasm.pc_csr_analyze(request, o, l))));
  } catch (e) {
    if (e.status === -3) throw new Error('Could not decode the subject or the requested extensions.');
    if (e.status === -5) throw new Error('The request asks for a type of alternative name that cannot be shown here.');
    throw e;
  }
}

// Check proof of possession before exposing any of the request fields.
// The signature covers the requested names but does not authorize them.
export function inspectCsr(input) {
  const bytes = typeof input === 'string' ? utf8(input) : asBytes(input);
  const [p, l] = put(bytes);
  let request;
  try {
    request = bytes[0] === 0x30 ? wasm.pc_csr_from_der(p, l) : wasm.pc_csr_from_pem(p, l);
  } finally {
    free(p, l);
  }
  if (!request) throw new Error('Could not parse a PKCS#10 request.');
  try {
    // Decode first: the signature check needs the subject to decode too, and
    // would report a broken one as a bad signature.
    const info = analyzeCsr(request);
    if (wasm.pc_csr_verify_self_signed(request) !== OK) {
      throw new Error('Could not verify the request signature.');
    }
    const der = withOutput(2048, (o, l) => wasm.pc_csr_to_der(request, o, l));
    const pem = fromUtf8(withOutput(3072, (o, l) => wasm.pc_csr_to_pem(request, o, l)));
    const spki = withOutput(1024, (o, l) => wasm.pc_csr_public_key_spki(request, o, l));
    return { info, der, pem, spki };
  } finally {
    wasm.pc_csr_free(request);
  }
}

function publicKeyPin(spki) {
  return 'sha256//' + toBase64(digest(HASH.SHA256, spki));
}

// ---- X.509 analysis ------------------------------------------------------

function withCertificate(input, fn) {
  const pem = typeof input === 'string';
  const [p, l] = put(pem ? utf8(input) : input);
  let handle;
  try {
    handle = pem ? wasm.pc_cert_from_pem(p, l) : wasm.pc_cert_from_der(p, l);
  } finally {
    free(p, l);
  }
  if (!handle) throw new Error('Could not parse an X.509 certificate from that input.');
  try {
    return fn(handle);
  } finally {
    wasm.pc_cert_free(handle);
  }
}

function inspectCertificate(input) {
  return withCertificate(input, (handle) => {
    const info = JSON.parse(fromUtf8(withOutput(4096, (o, l) => wasm.pc_cert_analyze(handle, o, l))));
    // DER field parsing is lazy. Reject empty certificate shells.
    if (!info.key) throw new Error('Could not decode the certificate public key.');
    const der = withOutput(2048, (o, l) => wasm.pc_cert_to_der(handle, o, l));
    const pem = fromUtf8(withOutput(3072, (o, l) => wasm.pc_cert_to_pem(handle, o, l)));
    const spki = withOutput(1024, (o, l) => wasm.pc_cert_public_key_spki(handle, o, l));
    info.der_bytes = der.length;
    info.fingerprints = {
      sha256: toHex(digest(HASH.SHA256, der)),
      sha1: toHex(digest(17 /* SHA-1 */, der)),
    };
    info.spki_pin = publicKeyPin(spki);
    info.self_signed = info.self_issued && wasm.pc_cert_verify(handle, handle) === OK;
    return { info, der, pem, spki };
  });
}

// Preserve the single-certificate API for callers that only need the report.
export function analyzeCert(input) {
  return inspectCertificate(input).info;
}

// Keep the original order. Only certificates make it into the results or
// downloads, even if the input also contains keys or other PEM labels.
export function analyzeCertificates(input) {
  if (typeof input !== 'string') {
    input = asBytes(input);
    if (input[0] === 0x30) return [inspectCertificate(input)];
    input = fromUtf8(input);
  }
  const results = [];
  let block = null;
  for (const line of input.split('\n')) {
    const text = line.trim();
    if (text === '-----BEGIN CERTIFICATE-----') {
      if (block) throw new Error('Nested certificate blocks.');
      block = [text];
    } else if (text === '-----END CERTIFICATE-----') {
      if (!block) throw new Error('Unexpected certificate end marker.');
      block.push(text);
      results.push(inspectCertificate(block.join('\n')));
      block = null;
    } else if (block) {
      block.push(text);
    }
  }
  if (block) throw new Error('Incomplete certificate block.');
  if (!results.length) throw new Error('No PEM certificates found.');
  return results;
}

// This is the TLS reference-name check alone. It cannot establish trust.
export function certificateMatchesHost(input, host) {
  return withCertificate(input, (handle) => {
    const [p, l] = put(utf8(host));
    try {
      const status = wasm.pc_cert_check_host(handle, p, l);
      if (status === OK) return true;
      if (status === -4) return false;
      throw new PcError(status);
    } finally {
      free(p, l);
    }
  });
}
