<script setup>
import { ref, computed, watch, onBeforeUnmount } from 'vue';
import { state, pc } from '../../store.js';
import { useKeyGeneration } from '../../lib/useKeyGeneration.js';
import OutputBlock from '../ui/OutputBlock.vue';

const inspecting = ref(false);
const supplied = ref('');
const checked = ref(null);
const inspectError = ref('');
let revision = 0;

function clearInspection() {
  revision++;
  checked.value = null;
  inspectError.value = '';
}
onBeforeUnmount(clearInspection);

async function inspect(file) {
  clearInspection();
  const job = revision;
  if (file) supplied.value = '';
  try {
    const input = file ? new Uint8Array(await file.arrayBuffer()) : supplied.value.trim();
    if (job !== revision) return;
    if (file && input.length !== file.size) throw new Error('Incomplete request file.');
    checked.value = pc.inspectCsr(input);
    supplied.value = checked.value.pem;
  } catch (e) {
    if (job === revision) inspectError.value = String(e.message || e);
  }
}
const source = ref('generate'); // generate | provide
const cn = ref('example.com');
const sansRaw = ref('example.com, www.example.com');

// generate mode
const GEN = [
  { kind: 'ed25519', name: 'Ed25519', params: null },
  { kind: 'ecdsa', name: 'ECDSA', params: [[1, 'P-256'], [2, 'P-384'], [3, 'P-521']] },
  { kind: 'rsa', name: 'RSA', params: [[2048, '2048-bit'], [3072, '3072-bit'], [4096, '4096-bit']], slow: true },
];
const genKind = ref('ed25519');
const genParam = ref(0);
const genCur = computed(() => GEN.find((g) => g.kind === genKind.value));
function pickGen(g) {
  genKind.value = g.kind;
  genParam.value = g.params ? g.params[0][0] : 0;
}

// provide mode
const provType = ref('ec'); // ec | ed25519 | rsa
const provPem = ref('');

const { generate, busy, cancel } = useKeyGeneration();
watch([inspecting, source, genKind, genParam, cn, sansRaw], cancel);
// Do not keep a pasted private key around once its panel is hidden.
watch([inspecting, source], () => { provPem.value = ''; });
const error = ref('');
const out = ref(null); // { csr, priv? }

const sans = () =>
  sansRaw.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);

async function build() {
  if (busy.value || state.status !== 'ready') return;
  error.value = '';
  if (!cn.value.trim()) {
    error.value = 'Enter a subject common name (CN).';
    return;
  }
  const request = { cn: cn.value.trim(), sans: sans() };
  try {
    if (source.value === 'generate') {
      const result = await generate(genKind.value, genParam.value, request);
      if (result) out.value = { ...pc.inspectCsr(result.csr), priv: result.priv };
    } else {
      if (!/-----BEGIN/.test(provPem.value)) {
        error.value = 'Paste a PEM private key (-----BEGIN … PRIVATE KEY-----).';
        return;
      }
      const key = pc.loadPrivatePem(provType.value, provPem.value.trim());
      try {
        const csr = pc.csrPem(provType.value, key.handle, request.cn, request.sans);
        out.value = pc.inspectCsr(csr);
      } finally {
        key.free();
      }
      provPem.value = '';
    }
  } catch (e) {
    error.value = e.status === -3
      ? 'Check the key encoding, IP addresses and name prefixes.'
      : String(e.message || e);
  }
}
const result = computed(() => inspecting.value ? checked.value : out.value);

// Lay out everything the request asks for. The names a CA certifies are the
// alternative names, which need not resemble the common name.
const KINDS = { dns: 'DNS', ip: 'IP', email: 'Email', uri: 'URI', dirname: 'Directory' };
const dn = (d) => [['CN', d.cn], ['O', d.o], ['OU', d.ou], ['C', d.c], ['email', d.email]]
  .filter(([, v]) => v !== null).map(([k, v]) => `${k}=${v}`).join(', ');
const label = ({ oid, name }) => name || oid;
const keyLabel = ({ algorithm, curve, bits }) => [algorithm, curve || (bits && `${bits}-bit`)].filter(Boolean).join(' · ');
function extensionLabel(e) {
  // The names and the CA flag have rows of their own. Show the rest as DER.
  const decoded = ['2.5.29.17', '2.5.29.19'].includes(e.oid);
  return [label(e), e.critical && 'critical', !decoded && e.value].filter(Boolean).join(' · ');
}
const rows = computed(() => {
  const info = result.value?.info;
  if (!info) return [];
  const list = [
    { title: 'Subject', values: info.subject_attributes.map((a) => `${label(a)}=${a.value}`) },
    { title: 'Requested alternative names', values: info.sans.map(({ type, value }) => `${KINDS[type] || type}: ${type === 'dirname' ? dn(value) : value}`) },
    { title: 'Public key', values: info.key ? [keyLabel(info.key)] : [] },
  ];
  if (info.is_ca) {
    const limit = info.path_len === null ? 'unlimited' : info.path_len;
    list.push({ title: 'Certificate authority', values: [`CA certificate requested · path length ${limit}`], warn: true });
  }
  if (info.extensions.length) list.push({ title: 'Requested extensions', values: info.extensions.map(extensionLabel) });
  if (info.other_attributes.length) list.push({ title: 'Other attributes (not decoded)', values: info.other_attributes.map(label) });
  return list;
});
const derUrl = computed(() => result.value ? 'data:application/pkcs10;base64,' + pc.toBase64(result.value.der) : '');
const spkiUrl = computed(() => result.value ? 'data:application/octet-stream;base64,' + pc.toBase64(result.value.spki) : '');
</script>

<template>
  <div class="tool">
    <div class="seg" role="group" aria-label="Request action">
      <button :class="{ on: !inspecting }" :aria-pressed="!inspecting" @click="inspecting = false">Create</button>
      <button :class="{ on: inspecting }" :aria-pressed="inspecting" @click="inspecting = true">Verify a request</button>
    </div>
    <template v-if="inspecting">
      <div>
        <label for="csr-file">Open a PEM or DER request</label>
        <input type="file" id="csr-file" accept=".csr,.pem,.der,.p10" @change="inspect($event.target.files?.[0]); $event.target.value = ''" />
      </div>
      <div>
        <label for="csr-text">Paste a PEM request</label>
        <textarea id="csr-text" v-model="supplied" @input="clearInspection" rows="5" spellcheck="false"></textarea>
      </div>
      <button class="btn btn-primary build" :disabled="!supplied.trim() || state.status !== 'ready'" @click="inspect()">Verify signature</button>
      <p v-if="inspectError" role="alert" class="err mono">{{ inspectError }}</p>
    </template>

    <template v-else>
      <div class="grid">
        <div>
          <label for="csr-cn">Common name (CN)</label>
          <input type="text" id="csr-cn" v-model="cn" spellcheck="false" placeholder="example.com" />
        </div>
        <div>
          <label for="csr-sans">Subject alternative names</label>
          <input type="text" id="csr-sans" v-model="sansRaw" spellcheck="false" placeholder="example.com, 192.0.2.1, ::1" />
        </div>
      </div>

      <p class="hint">Separate names with commas. Use DNS names, IPv4 or IPv6 addresses,
        <code>email:ops@example.com</code> or <code>URI:https://example.com/</code>.</p>
      <div class="seg" role="group" aria-label="Key source">
        <button :class="{ on: source === 'generate' }" :aria-pressed="source === 'generate'" @click="source = 'generate'">Generate a new key</button>
        <button :class="{ on: source === 'provide' }" :aria-pressed="source === 'provide'" @click="source = 'provide'">Use my own key</button>
      </div>

      <div v-if="source === 'generate'" class="keybox">
        <div class="algos" role="group" aria-label="Key algorithm">
          <button
            v-for="g in GEN"
            :key="g.kind"
            class="algo"
            :class="{ active: genKind === g.kind }"
            :aria-pressed="genKind === g.kind"
            @click="pickGen(g)"
          >
            {{ g.name }}
          </button>
        </div>
        <div v-if="genCur.params" class="ctl">
          <label for="csr-key-param">Parameters</label>
          <select id="csr-key-param" v-model.number="genParam">
            <option v-for="p in genCur.params" :key="p[0]" :value="p[0]">{{ p[1] }}</option>
          </select>
        </div>
        <p v-if="genCur.slow" class="note mono">RSA key generation can take several seconds.</p>
      </div>

      <div v-else class="keybox">
        <div class="ctl">
          <label for="csr-key-type">Key type</label>
          <select id="csr-key-type" v-model="provType">
            <option value="ec">ECDSA (SEC1 / PKCS#8)</option>
            <option value="ed25519">Ed25519 (PKCS#8)</option>
            <option value="rsa">RSA (PKCS#8 / PKCS#1)</option>
          </select>
        </div>
        <label for="csr-key">Private key PEM</label>
        <textarea id="csr-key" v-model="provPem" rows="5" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" placeholder="-----BEGIN PRIVATE KEY-----&#10;…&#10;-----END PRIVATE KEY-----"></textarea>
        <p class="hint">The key is cleared from this field once the request is created.</p>
      </div>

      <button class="btn btn-primary build" :disabled="busy" @click="build">
        <span v-if="busy" class="spinner"></span>
        {{ busy ? 'Building…' : 'Create CSR' }}
      </button>

      <button v-if="busy" class="btn cancel" @click="cancel">Cancel</button>

      <p v-if="error" role="alert" class="err mono">{{ error }}{{ out ? ' The previous result is shown below.' : '' }}</p>
    </template>

    <div v-if="result" class="results">
      <div class="summary">
        <strong>Signature verified</strong>
        <p class="hint">The signature proves possession of the key. It does not establish ownership of the requested names.</p>
        <dl>
          <template v-for="row in rows" :key="row.title">
            <dt>{{ row.title }}</dt>
            <dd :class="{ warn: row.warn }">
              <span v-for="(value, i) in row.values" :key="i" class="chip">{{ value }}</span>
              <template v-if="!row.values.length">none</template>
            </dd>
          </template>
          <dt>Public key pin</dt>
          <dd><code class="hex public">{{ result.info.spki_pin }}</code></dd>
        </dl>
      </div>
      <div class="exports">
        <a class="btn" :href="derUrl" download="request.der">Save DER</a>
        <a class="btn" :href="spkiUrl" download="request.spki.der">Save public key</a>
      </div>
      <OutputBlock v-if="!inspecting" label="certificate signing request" tone="public" :value="result.pem" filename="request.csr" />
      <div v-if="result.priv">
        <OutputBlock label="private key — save this, it is not recoverable" tone="secret" :value="result.priv" filename="private.pem" />
      </div>
    </div>
  </div>
</template>

<style scoped>
.tool {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 14px;
}
.seg {
  display: inline-flex;
  border: 1px solid var(--line);
  border-radius: var(--radius-sm);
  overflow: hidden;
  width: fit-content;
}
.seg button {
  font-family: var(--font-mono);
  font-size: 0.8rem;
  padding: 9px 16px;
  background: var(--ink-2);
  color: var(--dim);
  border: none;
  cursor: pointer;
}
.seg button.on {
  background: var(--violet-glow);
  color: var(--paper);
}
.keybox {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 16px;
  background: var(--ink-2);
  border: 1px solid var(--line-soft);
  border-radius: var(--radius-sm);
}
.algos {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}
.algo {
  font-family: var(--font-mono);
  font-size: 0.8rem;
  padding: 8px 14px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--line);
  background: var(--ink-3);
  color: var(--dim);
  cursor: pointer;
}
.algo.active {
  color: var(--paper);
  border-color: var(--violet);
  background: var(--violet-glow);
}
.ctl {
  max-width: 260px;
}
.build {
  align-self: flex-start;
  min-height: 44px;
}
.build:disabled {
  opacity: 0.7;
}
.spinner {
  width: 13px;
  height: 13px;
  border-radius: 50%;
  border: 2px solid rgba(255, 255, 255, 0.4);
  border-top-color: #fff;
  animation: spin 0.7s linear infinite;
}
@keyframes spin {
  to {
    transform: rotate(360deg);
  }
}
.note {
  font-size: 0.74rem;
  color: var(--amber);
  margin: 0;
}
.err {
  color: #ff9c9c;
  font-size: 0.82rem;
  margin: 0;
}
.summary, .hint {
  overflow-wrap: anywhere;
}
.summary strong {
  color: var(--teal-2);
}
.hint {
  color: var(--dim);
  font-size: 0.85rem;
  margin: 4px 0;
}
dl {
  margin: 14px 0 0;
}
dt {
  font-family: var(--font-mono);
  font-size: 0.68rem;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--muted);
}
dd {
  display: flex;
  flex-wrap: wrap;
  gap: 7px;
  margin: 6px 0 14px;
  font-size: 0.85rem;
}
.chip {
  /* Keep right-to-left text in one value from reordering its neighbours. */
  unicode-bidi: isolate;
  font-family: var(--font-mono);
  font-size: 0.74rem;
  padding: 4px 10px;
  border-radius: 6px;
  border: 1px solid var(--line-soft);
  background: var(--ink-2);
}
.warn .chip {
  color: var(--amber);
  border-color: rgba(255, 180, 84, 0.3);
}
.exports {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}
.exports a {
  text-decoration: none;
  font-size: 0.8rem;
}
.seg, input[type=file] {
  max-width: 100%;
}
.results {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
@media (max-width: 560px) {
  .grid {
    grid-template-columns: 1fr;
  }
}
</style>
