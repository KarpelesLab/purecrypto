// Run the actual WASI preview 1 CLI with only a temporary working directory
// preopened. Each command starts with fresh memory and the same compiled code.
import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { WASI } from 'node:wasi';

const path = process.argv[2] || 'target/wasm32-wasip1/release/purecrypto.wasm';
const module = await WebAssembly.compile(readFileSync(path));
const dir = mkdtempSync(join(tmpdir(), 'purecrypto-wasi-'));
const read = (file) => readFileSync(join(dir, file));

function run(...args) {
  const wasi = new WASI({
    version: 'preview1',
    args: ['purecrypto', ...args],
    preopens: { '.': dir },
    returnOnExit: true,
  });
  const instance = new WebAssembly.Instance(module, wasi.getImportObject());
  assert.equal(wasi.start(instance), 0, args.join(' '));
}

try {
  // Cross two 64 KiB boundaries, with an incomplete final Base64 quantum.
  run('rand', '150013', '-binary', '-out', 'input');
  const input = read('input');
  assert.equal(input.length, 150013);
  run('base64', '-A', '-in', 'input', '-out', 'encoded');
  assert.equal(read('encoded').toString().trim(), input.toString('base64'));
  run('base64', '-d', 'encoded', '-out', 'decoded');
  assert.deepEqual(read('decoded'), input);
  run('sum', 'sha256', 'input', 'decoded', '-out', 'SHA256SUMS');
  const digest = createHash('sha256').update(input).digest('hex');
  assert.equal(read('SHA256SUMS').toString(), `${digest}  input\n${digest}  decoded\n`);
  run('sum', 'sha256', '-check', '-status', 'SHA256SUMS');

  run('genpkey', '-algorithm', 'Ed25519', '-out', 'key.pem');
  run('pkey', '-in', 'key.pem', '-pubout', '-out', 'public.pem');
  const expected = createPublicKey(read('key.pem'));
  assert(expected.equals(createPublicKey(read('public.pem'))));
  run('req', '-key', 'key.pem', '-subj', '/CN=wasi.example',
    '-san', 'wasi.example,127.0.0.1,::1', '-out', 'request.pem');
  run('req', '-in', 'request.pem', '-verify', '-outform', 'DER', '-out', 'request.der');
  run('req', '-in', 'request.der', '-pubkey', '-out', 'request.pub');
  assert(expected.equals(createPublicKey(read('request.pub'))));
  console.log('WASI CLI passed entropy, codecs, checksums, key export and CSR checks');
} finally {
  rmSync(dir, { recursive: true, force: true });
}
