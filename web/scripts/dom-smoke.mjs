// Headless mount test: run the *built* client bundle in jsdom, wire the wasm
// + entropy, and assert the app renders and the live demos produce real output.
import { readFileSync, readdirSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import { createHash, X509Certificate } from 'node:crypto';
import { JSDOM } from 'jsdom';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const jsFile = readdirSync(path.join(dist, 'assets')).find((f) => /^index-.*\.js$/.test(f));
const wasm = readFileSync(path.join(dist, 'purecrypto.wasm'));

const dom = new JSDOM('<!doctype html><html><body><div id="app"></div></body></html>', {
  url: 'https://karpeleslab.github.io/purecrypto/',
  pretendToBeVisual: true,
});
const { window } = dom;
// Load the compiled styles too. Looking at textContent alone cannot catch
// a global selector that moves certificate metadata behind the background.
for (const file of readdirSync(path.join(dist, 'assets')).filter((f) => f.endsWith('.css'))) {
  const style = window.document.createElement('style');
  style.textContent = readFileSync(path.join(dist, 'assets', file), 'utf8');
  window.document.head.appendChild(style);
}

// Browser globals the bundle expects. node 22 already provides read-only
// `crypto`/`navigator`; only fill what jsdom needs and leave those alone.
globalThis.window = window;
globalThis.document = window.document;
if (!globalThis.navigator) globalThis.navigator = window.navigator;
if (!window.crypto) Object.defineProperty(window, 'crypto', { value: webcrypto });
for (const g of ['MutationObserver', 'HTMLElement', 'Node', 'Element', 'Event', 'CustomEvent',
  'SVGElement', 'Document', 'DocumentFragment', 'Text', 'Comment']) {
  if (window[g] && !globalThis[g]) globalThis[g] = window[g];
}
globalThis.requestAnimationFrame = window.requestAnimationFrame || ((cb) => setTimeout(cb, 16));

// First exercise recovery from an unavailable asset. Serve the actual
// binary with its production content type on the next request.
let requests = 0;
globalThis.fetch = async (url) => {
  if (!String(url).endsWith('purecrypto.wasm')) throw new Error('unexpected fetch: ' + url);
  if (++requests === 1) return new Response(null, { status: 503 });
  return new Response(wasm, { headers: { 'Content-Type': 'application/wasm' } });
};

await import(path.join(dist, 'assets', jsFile));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
await sleep(0);
const retry = window.document.querySelector('#tools [role=alert] button');
const loadFailed = window.document.querySelector('#demos [role=alert]')?.textContent.includes('HTTP 503');
retry?.click();
retry?.click();
// Wait for wasm load + reactive effects to settle.
for (let i = 0; i < 60; i++) {
  await sleep(50);
  if (window.document.querySelector('.status[data-s="ready"]')) break;
}
await sleep(200);

const text = window.document.body.textContent;
let fail = 0;
const check = (name, cond) => {
  console.log(`  ${cond ? 'ok  ' : 'FAIL'} ${name}`);
  if (!cond) fail++;
};

const doc = window.document;
const $ = (s) => doc.querySelector(s);
const cardBy = (id) => [...doc.querySelectorAll('.demo')].find((c) => c.textContent.includes(id));

check('app mounted (hero headline present)', /live in your browser/i.test(text));
check('capability matrix rendered', /Post-quantum/.test(text) && /TLS 1\.2 \/ 1\.3/.test(text));
check('philosophy section rendered', !!$('#philosophy') && /Nothing foreign to trust/.test(text)
  && /No foreign code/.test(text) && /Runs where Rust runs/.test(text));
check('HTTP failure shows an actionable error', loadFailed && !!retry);
check('repeated retry shares one load and clears errors', requests === 2 && !!$('.status[data-s="ready"]')
  && !$('#tools [role=alert]') && !$('#demos [role=alert]'));
check('hero produced a live digest (hex bytes)', doc.querySelectorAll('.instrument .byte').length >= 16
  && /[0-9a-f]{2}/.test($('.instrument .byte')?.textContent || ''));
check('AEAD demo decrypted round-trip', /decrypt →/.test(text) && !/authentication failed/.test(text));
const aead = () => [...cardBy('D.01').querySelectorAll('.keys .hex')].map((el) => el.textContent);
const beforeEdit = aead();
await setValue('aead-plaintext', 'attack at dusk');
const afterEdit = aead();
check('AEAD demo draws a fresh nonce for every plaintext', /^[0-9a-f]{24}$/.test(afterEdit[1])
  && beforeEdit[0] === afterEdit[0] && beforeEdit[1] !== afterEdit[1]
  && cardBy('D.01').querySelector('.val').textContent === 'attack at dusk');
check('Ed25519 verified', !!cardBy('D.02') && /signature valid/.test(cardBy('D.02').textContent));
check('ML-KEM secrets agreed', /shared secrets match/.test(text));
const demoFields = [...doc.querySelectorAll('#demos input, #demos select, #demos textarea')];
check('every demo input has a linked, visible label', demoFields.length >= 5
  && demoFields.every(field => field.labels?.[0]?.textContent.trim()));
const navigation = [...doc.querySelectorAll('nav')].map(nav => nav.getAttribute('aria-label'));
check('navigation regions have distinct names', navigation.length >= 2
  && navigation.every(Boolean) && new Set(navigation).size === navigation.length);
for (const id of ['ed25519-message', 'mldsa-message']) {
  const field = doc.getElementById(id);
  const verdict = field.closest('.demo').querySelector('[role="status"]');
  const original = field.value;
  await setValue(id, original + '!');
  check(id + ' reports when the signed message changes', verdict?.textContent.includes('invalid'));
  await setValue(id, original);
  check(id + ' reports when the signed message is restored', verdict?.textContent.includes('signature valid'));
}

function clipboard(value) {
  Object.defineProperty(globalThis.navigator, 'clipboard', { configurable: true, value });
}
const chip = $('.hero .chip');
clipboard(undefined);
chip.click();
await sleep(0);
check('missing clipboard reports failure on the install command', chip.textContent.includes('copy failed'));
let written;
clipboard({ async writeText(text) { written = text; } });
chip.click();
await sleep(0);
check('retry copies the exact install command', written === 'cargo add purecrypto' && chip.textContent.includes('copied'));

// ML-DSA card: verified + a signature preview that actually changes on re-sign.
const dsa = cardBy('D.04');
check('ML-DSA verified', !!dsa && /signature valid/.test(dsa.textContent));
const sigBefore = dsa?.querySelector('.live-row:nth-child(2) .hex')?.textContent;
check('ML-DSA shows a signature preview', !!sigBefore && /[0-9a-f]{2}/.test(sigBefore));
[...dsa.querySelectorAll('button')].find((b) => /re-sign/i.test(b.textContent))?.click();
await sleep(150);
const sigAfter = dsa?.querySelector('.live-row:nth-child(2) .hex')?.textContent;
check('ML-DSA re-sign changes the signature (hedged)', sigBefore && sigAfter && sigBefore !== sigAfter);

// Tools section.
check('tools section present', !!$('#tools') && doc.querySelectorAll('#tools .tab').length >= 4);
check('hash tool shows a digest', /[0-9a-f]{32}/.test($('#tools .digest')?.textContent || ''));

const tabStops = () => doc.querySelectorAll('#tools [role=tab][tabindex="0"]');
const panel = $('#tool-panel');
async function tabKey(key) {
  doc.activeElement.dispatchEvent(new window.KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }));
  await sleep(0);
  return doc.activeElement.id;
}
$('#tool-tab-hash').focus();
check('tools panel is labelled by the active tab', tabStops().length === 1
  && panel.getAttribute('aria-labelledby') === tabStops()[0].id && tabStops()[0].getAttribute('aria-controls') === panel.id);
check('arrow keys wrap and Home/End move focus', await tabKey('ArrowLeft') === 'tool-tab-cert'
  && await tabKey('ArrowRight') === 'tool-tab-hash' && await tabKey('End') === 'tool-tab-cert'
  && await tabKey('Home') === 'tool-tab-hash' && await tabKey('ArrowRight') === 'tool-tab-file');
check('moving focus preserves the current tool', !!$('#hash-input') && !$('#file-algorithms')
  && tabStops().length === 1 && tabStops()[0] === doc.activeElement);
panel.focus();
await sleep(0);
check('returning to the tab list starts at the selected tab', tabStops()[0].id === 'tool-tab-hash');

async function setValue(id, value) {
  const control = $('#' + id);
  control.value = value;
  control.dispatchEvent(new window.Event(control.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
  await sleep(0);
}
const textDigest = () => $('#tools .digest')?.textContent;
const digestFor = (data, format = 'hex') => createHash('sha256').update(data).digest(format);
await setValue('hash-input', '🌍');
check('text hashing counts UTF-8 bytes', textDigest() === digestFor('🌍') && $('#hash-size').textContent.includes('4 bytes'));
await setValue('hash-input-format', 'hex');
await setValue('hash-input', '61 zz 62');
check('invalid hex hides stale digest and copy button', !textDigest()
  && $('#hash-error')?.textContent.includes('hexadecimal') && !$('#tools .mini'));
await setValue('hash-input', '123');
check('odd hex is refused', !textDigest() && $('#hash-error')?.textContent.includes('two digits'));
await setValue('hash-input', '');
check('empty hex hashes the empty message', textDigest() === digestFor(''));
await setValue('hash-input', '61 62\n63');
check('spaced hex hashes exact bytes', textDigest() === digestFor('abc') && !$('#hash-error'));
await setValue('hash-expected', digestFor('abc').toUpperCase());
check('text comparison is case insensitive in hex', $('#hash-comparison').textContent === 'Digest matches.');
await setValue('hash-input-format', 'base64');
await setValue('hash-input', 'YQ=');
check('rejects incomplete base64 padding', !textDigest() && !$('#hash-comparison').textContent);
await setValue('hash-input', 'YQ');
await setValue('hash-output-format', 'base64');
check('unpadded input gives standard Base64 output', textDigest() === digestFor('a', 'base64'));
await setValue('hash-expected', digestFor('abc', 'base64'));
check('comparison identifies a different digest', $('#hash-comparison').textContent === 'Digest does not match.');
await setValue('hash-input-format', 'base64url');
await setValue('hash-input', '-_8');
await setValue('hash-output-format', 'base64url');
const urlDigest = digestFor(Buffer.from([251, 255]), 'base64url');
await setValue('hash-expected', urlDigest);
check('URL-safe Base64 round trip', textDigest() === urlDigest && $('#hash-comparison').textContent === 'Digest matches.');

function deferred() {
  let resolve, reject;
  const promise = new Promise((ok, fail) => { resolve = ok; reject = fail; });
  return { promise, resolve, reject };
}
const slowCopy = deferred();
clipboard({ writeText: () => slowCopy.promise });
$('#tools .mini').click();
await setValue('hash-input', 'YQ');
slowCopy.resolve();
await sleep(0);
check('late clipboard success does not mark a new digest as copied', $('#tools .mini').textContent === 'copy');

// Complete a superseded read *after* its replacement. The old reader
// deliberately ignores cancellation to exercise the component's job guard.
[...doc.querySelectorAll('#tools .tab')].find((t) => /Hash a file/.test(t.textContent)).click();
await sleep(0);
function dropFile(name, reader, size = 3) {
  const event = new window.Event('drop', { bubbles: true, cancelable: true });
  event.dataTransfer = { files: [{ name, size, stream: () => ({ getReader: () => reader }) }] };
  $('#tools .drop').dispatchEvent(event);
}
function pendingReader() {
  const { promise: pending, resolve, reject } = deferred();
  return {
    resolve, reject,
    read: () => pending,
    async cancel() { this.cancelled = true; },
    releaseLock() { this.released = true; },
  };
}
const first = pendingReader();
const second = pendingReader();
dropFile('one', first);
dropFile('two', second);
second.reject(new Error('superseded'));
const third = pendingReader();
dropFile('three', third);
await sleep(0);
check('stale errors leave the active read in progress', !!$('#tools .bar') && !$('#tools .err'));
third.read = async () => ({ done: true });
third.resolve({ value: new TextEncoder().encode('abc') });
await sleep(0);
first.resolve({ done: true });
await sleep(0);
check('superseded readers cancelled and unlocked', first.cancelled && second.cancelled
  && first.released && second.released && third.released);
check('latest file owns the displayed digest', $('#tools .fn')?.textContent === 'three'
  && $('#tools .row .hex')?.textContent === createHash('sha256').update('abc').digest('hex'));
const mode = $('#file-algorithms');
const expected = $('#file-expected');
async function chooseMode(value) {
  mode.value = value;
  mode.dispatchEvent(new window.Event('change', { bubbles: true }));
  await sleep(0);
}
async function compareDigest(value) {
  expected.value = value;
  expected.dispatchEvent(new window.Event('input', { bubbles: true }));
  await sleep(0);
  return $('#file-comparison').textContent;
}
const sample = new TextEncoder().encode('abc');
let reads = 0;
const repeatable = {
  async read() { return ++reads % 2 ? { value: sample } : { done: true }; },
  releaseLock() {},
};
dropFile('sample.dat', repeatable);
await sleep(0);
await chooseMode('pair');
check('pair preset recomputes the selected file', reads === 4
  && [...doc.querySelectorAll('#tools .row .alg')].map((el) => el.textContent).join(',') === 'SHA-256,BLAKE3');
const previous = deferred();
const rowButtons = doc.querySelectorAll('#tools .row button');
clipboard({ writeText: () => previous.promise });
rowButtons[0].click();
clipboard({ async writeText(text) { written = text; } });
rowButtons[1].click();
await sleep(0);
previous.reject(new Error('denied'));
await sleep(0);
check('late clipboard rejection leaves the latest file row copied', !$('#tools .err')
  && rowButtons[0].textContent === 'copy' && rowButtons[1].textContent === '✓'
  && written === doc.querySelectorAll('#tools .row code')[1].textContent);

const sha = createHash('sha256').update('abc').digest('hex');
check('comparison accepts uppercase hex and highlights the matching row',
  await compareDigest('  ' + sha.toUpperCase() + ' ') === 'Matches SHA-256'
  && $('#tools .matched .alg')?.textContent === 'SHA-256');
check('mismatches and malformed digests are distinct',
  (await compareDigest('00'.repeat(32))).includes('No match')
  && (await compareDigest('oops')).includes('hexadecimal') && !$('#tools .matched'));
await compareDigest(sha);
check('typing a digest never re-reads the file', reads === 4);
const save = $('#tools .export');
const report = JSON.parse(decodeURIComponent(save.href.split(',')[1]));
check('file digest download contains the file identity and selected digests',
  save.download === 'sample.dat.hashes.json' && report.name === 'sample.dat' && report.size === 3
  && report.digests.length === 2 && report.digests[0].hex === sha);
await chooseMode('15');
check('single algorithm selection removes stale matches', doc.querySelectorAll('#tools .row').length === 1
  && $('#tools .row .alg').textContent === 'BLAKE3' && !$('#tools .matched')
  && $('#file-comparison').textContent.includes('No match'));
await compareDigest('');
const short = pendingReader();
dropFile('incomplete', short);
short.resolve({ done: true });
await sleep(0);
check('short reads do not publish a partial digest or download', short.released
  && !$('#tools .row') && !$('#tools .export') && $('#tools .err')?.textContent.includes('Incomplete'));
const failed = pendingReader();
dropFile('failed', failed);
failed.reject(new Error('read failed'));
await sleep(0);
check('failed reads clear results and release the reader', failed.released
  && !$('#tools .bar') && !$('#tools .row') && $('#tools .err')?.textContent === 'read failed');
const cancelled = pendingReader();
dropFile('cancelled', cancelled);
await sleep(0);
$('#tools .filebar button').click();
cancelled.resolve({ done: true });
await sleep(0);
check('manual cancellation clears progress', cancelled.cancelled && cancelled.released
  && !$('#tools .bar') && !$('#tools .fn') && !$('#tools .row'));
// Hold worker completion until after cancellation or navigation. The real
// second WebAssembly instance is exercised separately in smoke.mjs.
let worker;
globalThis.Worker = class {
  postMessage(data) { worker = this; this.data = data; }
  terminate() { this.stopped = true; }
};
dropFile('worker.dat', null, 4 * 1024 * 1024);
worker.onmessage({ data: { progress: 0.36 } });
await sleep(0);
check('large files use a worker with the current algorithms and show progress', worker.data.file.name === 'worker.dat'
  && worker.data.algorithms.length === 1 && worker.data.algorithms[0].name === 'BLAKE3'
  && $('#tools .bar')?.getAttribute('aria-valuenow') === '36');
const oldWorker = worker;
dropFile('replacement.dat', null, 2 * 1024 * 1024);
oldWorker.onmessage({ data: { progress: 1 } });
oldWorker.onmessage({ data: { error: 'stale' } });
await sleep(0);
check('replacing a large file stops the old worker and ignores queued messages', oldWorker.stopped
  && $('#tools .bar')?.getAttribute('aria-valuenow') === '0' && !$('#tools .err'));
$('#tools .filebar button').click();
await sleep(0);
check('file cancellation terminates the worker', worker.stopped && !$('#tools .bar') && !$('#tools .fn'));
const switched = pendingReader();
dropFile('switch', switched);

// Switch to the Key generator tab and generate an Ed25519 key.
[...doc.querySelectorAll('#tools .tab')].find((t) => /Key generator/.test(t.textContent))?.click();
await sleep(60);
check('switching tabs cancels file reading', switched.cancelled);
switched.resolve({ done: true });
[...doc.querySelectorAll('#tools button')].find((b) => /Generate keypair/.test(b.textContent))?.click();
await sleep(250);
const toolsText = $('#tools').textContent;
check('keygen tool produced a private key PEM', /BEGIN PRIVATE KEY/.test(toolsText));
check('keygen tool produced a public key PEM', /BEGIN PUBLIC KEY/.test(toolsText));

const pub = $('#tools .results .out:last-child');
const copyPublic = pub.querySelector('.mini');
check('public and private key actions have distinct names',
  copyPublic.getAttribute('aria-label') === 'Copy public key'
  && !!$('#tools button[aria-label="Download public key"]')
  && !!$('#tools button[aria-label="Copy private key"]')
  && !!$('#tools button[aria-label="Download private key"]'));
clipboard({ async writeText() { throw new Error('denied'); } });
copyPublic.click();
await sleep(0);
check('denied clipboard prompts manual copy without hiding output', pub.querySelector('[role=alert]')?.textContent.includes('manually')
  && pub.querySelector('pre').textContent.includes('BEGIN PUBLIC KEY') && copyPublic.textContent === 'copy');
clipboard({ async writeText(text) { written = text; } });
copyPublic.click();
await sleep(0);
check('copying public PEM clears the error', written === pub.querySelector('pre').textContent
  && !pub.querySelector('[role=alert]') && copyPublic.textContent.includes('copied'));

$('#tools .clear').click();
await sleep(0);
check('clearing the generated keys removes both outputs', !$('#tools .results'));
const chooseRsa = async () => {
  [...doc.querySelectorAll('#tools .algo')].find((b) => b.textContent.trim() === 'RSA').click();
  await sleep(0);
  const selected = doc.querySelectorAll('#tools [role=group][aria-label="Key algorithm"] [aria-pressed=true]');
  check('RSA is the only selected algorithm', selected.length === 1 && selected[0].textContent.trim() === 'RSA');
};
await chooseRsa();
$('#tools .gen').click();
await sleep(0);
check('RSA worker receives compiled module and the selected size',
  worker.data.module instanceof WebAssembly.Module && worker.data.param === 2048 && $('#tools .gen').disabled);
$('#tools .cancel').click();
worker.onmessage({ data: { result: { pub: 'late', priv: 'late' } } });
await sleep(0);
check('cancel stops the worker and ignores late results', worker.stopped && !$('#tools .gen').disabled
  && !$('#tools .results'));
$('#tools .gen').click();
worker.onerror();
await sleep(0);
check('worker failure permits retry', worker.stopped && !$('#tools .gen').disabled && !!$('#tools [role=alert]'));
$('#tools .gen').click();

// Build and verify a CSR with DNS, IP, email and URI entries.
[...doc.querySelectorAll('#tools .tab')].find((t) => /^CSR|CSR$/.test(t.textContent) || /PKCS#10/.test(t.textContent))?.click();
await sleep(60);
check('leaving the tool terminates key generation', worker.stopped);
await chooseRsa();
$('#tools .build').click();
await sleep(0);
check('CSR worker receives the requested subject', worker.data.request.cn === 'example.com' && !worker.stopped);
await setValue('csr-cn', 'new.example');
check('changing the subject cancels the previous request', worker.stopped && !$('#tools .build').disabled);
delete globalThis.Worker;
[...doc.querySelectorAll('#tools .algo')].find((b) => b.textContent.trim() === 'Ed25519').click();
await setValue('csr-cn', 'example.com');
await setValue('csr-sans', 'example.com, ::1, IP:192.0.2.1, email:ops@example.com, URI:urn:example:service');
[...doc.querySelectorAll('#tools button')].find((b) => /Create CSR/.test(b.textContent))?.click();
await sleep(250);
check('CSR tool produced a certificate request', /BEGIN CERTIFICATE REQUEST/.test($('#tools').textContent));

const signedRequest = $('#tools .results pre').textContent;
const requestPin = $('#tools .summary code').textContent;
const generatedKey = $('#tools .results pre.secret').textContent;
// The value(s) under a heading of the request summary.
const asked = (title) => [...doc.querySelectorAll('#tools .summary dt')]
  .find((el) => el.textContent === title)?.nextElementSibling.textContent;
check('CSR reports verified signature and public key pin', $('#tools .summary').textContent.includes('Signature verified')
  && requestPin.startsWith('sha256//'));
[...doc.querySelectorAll('#tools button')].find((b) => b.textContent.trim() === 'Verify a request').click();
await sleep(0);
check('CSR action reports verification mode', $('#tools .seg [aria-pressed=true]')?.textContent === 'Verify a request'
  && $('#tools .seg [aria-pressed=false]')?.textContent === 'Create');
await setValue('csr-text', signedRequest);
$('#tools .build').click();
await sleep(0);
check('inspect CSR without private key', $('#tools .summary code')?.textContent === requestPin
  && !$('#tools .results pre') && $('#tools .exports a')?.download === 'request.der');
await setValue('csr-text', 'malformed CSR');
$('#tools .build').click();
await sleep(0);
check('invalid CSR clears verification and exports', !!$('#tools .err') && !$('#tools .summary') && !$('#tools .exports'));
await setValue('csr-text', readFileSync(path.join(here, 'testcsr.pem'), 'utf8'));
$('#tools .build').click();
await sleep(0);
check('verification lists requested names that differ from the common name',
  asked('Subject') === 'C=JPL=TokyoO=Example <b>Corp</b>CN=intranet.example'
  && asked('Requested alternative names') === 'DNS: login.victim.exampleDNS: *.victim.exampleIP: 192.0.2.1'
  && !$('#tools .summary b'));
check('verification shows key type, CA request and extensions', asked('Public key') === 'ECDSA · P-256'
  && asked('Certificate authority') === 'CA certificate requested · path length 0'
  && asked('Requested extensions') === 'subjectAltNamebasicConstraints · criticalkeyUsage · critical · 03020204'
  && asked('Other attributes (not decoded)') === 'challengePassword');

// Build a request with a supplied key. The PEM must not outlive its use.
const choose = async (label) => {
  [...doc.querySelectorAll('#tools .seg button')].find((b) => b.textContent.trim() === label).click();
  await sleep(0);
};
await choose('Create');
await choose('Use my own key');
check('private key field opts out of form persistence', ['autocomplete', 'autocorrect', 'autocapitalize']
  .every((name) => $('#csr-key').getAttribute(name) === 'off') && $('#csr-key').getAttribute('spellcheck') === 'false');
await setValue('csr-key', generatedKey);
await setValue('csr-key-type', 'rsa');
$('#tools .build').click();
await sleep(0);
check('a failed build keeps the key for another attempt', !!$('#tools .err') && $('#csr-key').value === generatedKey);
await setValue('csr-key-type', 'ed25519');
await setValue('csr-cn', 'supplied.example');
$('#tools .build').click();
await sleep(0);
check('the supplied key is cleared once the request is built', !$('#tools .err') && $('#csr-key').value === ''
  && asked('Subject') === 'CN=supplied.example' && $('#tools .summary code').textContent === requestPin);
for (const [away, back] of [['Generate a new key', 'Use my own key'], ['Verify a request', 'Create']]) {
  await setValue('csr-key', generatedKey);
  await choose(away);
  await choose(back);
  check('the supplied key is cleared by leaving for: ' + away, $('#csr-key')?.value === '');
}

// Switch to the X.509 analyzer, load the example, verify the report renders.
check('tools now has 5 tabs', doc.querySelectorAll('#tools .tab').length === 5);
[...doc.querySelectorAll('#tools .tab')].find((t) => /analyzer/i.test(t.textContent))?.click();
await sleep(60);
[...doc.querySelectorAll('#tools button')].find((b) => /Load an example/.test(b.textContent))?.click();
await sleep(200);
const certText = $('#tools').textContent;
check('X.509 analyzer parsed the example', /analyzer\.example/.test(certText) && /ECDSA · P-256/.test(certText));
check('X.509 analyzer shows SANs + usages', /DNS: analyzer\.example/.test(certText) && /TLS server auth/.test(certText));
const fields = [...doc.querySelectorAll('#tools .report .field')];
check('certificate fields stay in the report layout', fields.length >= 10 && fields.every((field) => {
  const css = window.getComputedStyle(field);
  return css.display === 'flex' && css.position !== 'fixed' && css.zIndex !== '-1';
}));
check('X.509 analyzer shows a SHA-256 fingerprint', /[0-9a-f]{64}/.test($('#tools .fp .hex')?.textContent || ''));

check('X.509 analyzer shows CA path length and SPKI pin', certText.includes('Path length')
  && certText.includes('unlimited') && /sha256\/\/[A-Za-z0-9+/]{43}=/.test(certText));
const certButton = (label) => [...doc.querySelectorAll('#tools button')].find((b) => b.textContent.trim() === label);
const paste = async (value) => {
  const editor = $('#tools textarea');
  editor.value = value;
  editor.dispatchEvent(new window.Event('input', { bubbles: true }));
  await sleep(0);
};
const example = $('#tools textarea').value;
const leaf = readFileSync(path.join(here, 'testleaf.pem'), 'utf8');
await paste(example + '\n' + leaf);
check('editing a PEM clears the old analysis', !$('#tools .report'));
certButton('Analyze').click();
await sleep(0);
check('PEM bundle offers both entries', $('#cert-select')?.options.length === 2);
await setValue('cert-host', '192.0.2.10');
check('DNS/IP matcher uses the first entry', $('#cert-match').textContent === 'Name matches.');
await setValue('cert-select', '1');
check('second certificate updates CA, SANs and match', $('#cert-match').textContent === 'Name does not match.'
  && !$('#tools .report').textContent.includes('Path length')
  && $('#tools .report').textContent.includes('ops@bundle.example')
  && $('#tools .report').textContent.includes('https://bundle.example/profile'));
await setValue('cert-host', '2001:db8::1');
check('IPv6 matches on the second entry', $('#cert-match').textContent === 'Name matches.');
const saves = [...doc.querySelectorAll('#tools .exports a')];
const downloadBody = (i) => saves[i].getAttribute('href').split(',')[1];
const refCert = new X509Certificate(leaf);
check('certificate downloads match selected source', saves.length === 4
  && decodeURIComponent(downloadBody(0)).trim() === leaf.trim()
  && Buffer.from(downloadBody(1), 'base64').equals(refCert.raw)
  && Buffer.from(downloadBody(2), 'base64').equals(refCert.publicKey.export({ type: 'spki', format: 'der' }))
  && JSON.parse(decodeURIComponent(downloadBody(3))).subject.cn === 'bundle.example');
function dropCert(promise, size) {
  const event = new window.Event('drop', { bubbles: true, cancelable: true });
  event.dataTransfer = { files: [{ size, arrayBuffer: () => promise }] };
  $('#tools .drop').dispatchEvent(event);
}
const slow = pendingReader();
const later = Buffer.from(example);
dropCert(slow.read(), later.byteLength);
dropCert(Promise.resolve(refCert.raw), refCert.raw.byteLength);
await sleep(0);
slow.resolve(later);
await sleep(0);
check('slow certificate read cannot replace a newer DER selection', $('#tools .lead-cn').textContent === 'bundle.example');
dropCert(Promise.reject(new Error('file unavailable')), 10);
await sleep(0);
check('file failures replace the old report with a diagnostic', !$('#tools .report')
  && $('#tools .err').textContent === 'file unavailable');
certButton('Clear').click();
await sleep(0);
check('clear resets the analyzer', !$('#tools .report') && !$('#tools textarea').value && !$('#tools .err'));

console.log(fail ? `\n${fail} checks FAILED` : '\nall render + tool checks passed');
// jsdom keeps timers alive; exit explicitly.
process.exit(fail ? 1 : 0);
