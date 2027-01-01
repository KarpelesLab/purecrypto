<script setup>
import { ref, computed, shallowRef, onBeforeUnmount, watch } from 'vue';
import { state, pc } from '../../store.js';

const dragging = ref(false);
const busy = ref(false);
const file = shallowRef(null);
const mode = ref('all');
const algorithms = computed(() => state.status === 'ready' ? pc.supportedHashes() : []);
const selected = computed(() => algorithms.value.filter(({ id }) =>
  mode.value === 'all' || (mode.value === 'pair' && [pc.HASH.SHA256, pc.HASH.BLAKE3].includes(id))
  || mode.value === String(id)));
const expected = ref('');
const comparison = computed(() => {
  const hex = expected.value.trim().toLowerCase();
  if (!hex) return null;
  if (!/^[0-9a-f]+$/.test(hex) || hex.length % 2) {
    return { message: 'Enter a hexadecimal digest with two digits per byte.' };
  }
  if (!results.value.length) return null;
  const match = results.value.find((row) => row.hex === hex);
  return match ? { match, message: `Matches ${match.name}` }
    : { message: 'No match among the selected digests.' };
});
const download = computed(() => {
  if (!file.value || !results.value.length) return '';
  const { name, size } = file.value;
  const json = JSON.stringify({ name, size, digests: results.value }, null, 2);
  return 'data:application/json;charset=utf-8,' + encodeURIComponent(json + '\n');
});
const progress = ref(0); // 0..1
const results = ref([]); // [{ name, hex, bits }]
const stats = ref(null); // { ms, mbps }
const error = ref('');

function fmtSize(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MB`;
  return `${(n / 1073741824).toFixed(2)} GB`;
}

let active = null;
function cancel() {
  if (!active) return;
  const job = active;
  active = null;
  busy.value = false;
  file.value = null;
  job.hash?.dispose();
  job.reader?.cancel().catch(() => {});
}
watch(mode, () => {
  if (file.value) hashFile(file.value);
});
let copyTimer;
onBeforeUnmount(() => {
  clearTimeout(copyTimer);
  cancel();
});

async function hashFile(f) {
  if (state.status !== 'ready' || !f) return;
  cancel();
  const job = {};
  active = job;
  copiedRow.value = -1;
  error.value = '';
  results.value = [];
  stats.value = null;
  file.value = f;
  busy.value = true;
  progress.value = 0;

  // One pass: stream chunks, update every hasher from each chunk exactly once.
  try {
    job.hash = pc.multiHash(selected.value);
    job.reader = f.stream().getReader();
    const t0 = performance.now();
    let bytes = 0;
    for (;;) {
      const { done, value } = await job.reader.read();
      if (active !== job) return;
      if (done) break;
      job.hash.updateChunk(value);
      bytes += value.length;
      progress.value = f.size ? bytes / f.size : 1;
    }
    if (bytes !== f.size) throw new Error(`Incomplete file read. Expected ${f.size} bytes, received ${bytes}.`);
    results.value = job.hash.finish();
    const ms = performance.now() - t0;
    stats.value = { ms, mbps: ms > 0 ? f.size / 1048576 / (ms / 1000) : 0 };
    progress.value = 1;
  } catch (e) {
    if (active === job) {
      error.value = String(e?.message || e);
      job.reader?.cancel().catch(() => {});
    }
  } finally {
    job.hash?.dispose();
    job.reader?.releaseLock();
    if (active === job) {
      active = null;
      busy.value = false;
    }
  }
}

function onDrop(e) {
  dragging.value = false;
  const f = e.dataTransfer?.files?.[0];
  if (f) hashFile(f);
}
function onPick(e) {
  const f = e.target.files?.[0];
  e.target.value = ''; // Permit selecting the same file again after cancellation.
  if (f) hashFile(f);
}

const copiedRow = ref(-1);
async function copy(row, i) {
  try {
    await navigator.clipboard.writeText(row.hex);
    if (results.value[i] !== row) return;
    clearTimeout(copyTimer);
    error.value = '';
    copiedRow.value = i;
    copyTimer = setTimeout(() => (copiedRow.value = -1), 1200);
  } catch {
    if (results.value[i] === row) error.value = 'Clipboard unavailable. Select the digest to copy it manually.';
  }
}
const pct = computed(() => Math.round(progress.value * 100));
</script>

<template>
  <div class="tool">
    <div class="controls">
      <div>
        <label for="file-algorithms">Algorithms</label>
        <select id="file-algorithms" v-model="mode" :disabled="!algorithms.length">
          <option value="all">All available ({{ algorithms.length }})</option>
          <option value="pair">SHA-256 + BLAKE3</option>
          <option v-for="alg in algorithms" :key="alg.id" :value="String(alg.id)">{{ alg.name }}</option>
        </select>
      </div>
      <div>
        <label for="file-expected">Expected digest (optional)</label>
        <input id="file-expected" v-model="expected" type="text" autocomplete="off" spellcheck="false"
          placeholder="Paste hexadecimal to compare" aria-describedby="file-comparison" />
      </div>
    </div>
    <label
      class="drop"
      :class="{ over: dragging }"
      @dragover.prevent="dragging = true"
      @dragleave.prevent="dragging = false"
      @drop.prevent="onDrop"
    >
      <input class="picker" type="file" @change="onPick" :disabled="!algorithms.length" />
      <div class="drop-inner">
        <span class="di">⇪</span>
        <span class="dt">Drop a file here, or click to choose</span>
        <span class="ds mono">one pass · {{ selected.length }} {{ selected.length === 1 ? 'algorithm' : 'algorithms' }} · never uploaded</span>
      </div>
    </label>

    <div v-if="file" class="filebar mono">
      <span class="fn">{{ file.name }}</span>
      <span class="fs">{{ fmtSize(file.size) }}</span>
      <button v-if="busy" class="mini" @click="cancel">Cancel</button>
      <span v-if="stats" class="fr">{{ stats.ms.toFixed(0) }} ms · {{ stats.mbps.toFixed(0) }} MB/s</span>
    </div>

    <div v-if="busy" class="bar" role="progressbar" aria-label="Hashing file" :aria-valuenow="pct">
      <div class="bar-fill" :style="{ width: pct + '%' }"></div>
      <span class="bar-lbl mono">{{ pct }}%</span>
    </div>

    <p v-if="error" role="alert" class="err mono">{{ error }}</p>
    <div v-show="comparison || download" class="summary">
      <span id="file-comparison" role="status" :class="{ err: comparison && !comparison.match }">{{ comparison?.message }}</span>
      <a v-if="download" class="mini export" :href="download" :download="file.name + '.hashes.json'">Save JSON</a>
    </div>

    <div v-if="results.length" class="rows">
      <div v-for="(r, i) in results" :key="r.name" class="row" :class="{ matched: comparison?.match === r }">
        <span class="alg mono">{{ r.name }}</span>
        <code class="hex public">{{ r.hex }}</code>
        <button class="mini" :aria-label="'Copy ' + r.name" @click="copy(r, i)">{{ copiedRow === i ? '✓' : 'copy' }}</button>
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
.controls {
  display: grid;
  grid-template-columns: minmax(150px, 1fr) minmax(0, 2fr);
  gap: 14px;
}
.summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  color: var(--teal-2);
  font-size: 0.88rem;
}
.picker {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
}
.drop:focus-within {
  outline: 2px solid var(--teal);
  outline-offset: 3px;
}
.drop {
  display: block;
  border: 1.5px dashed var(--line);
  border-radius: var(--radius);
  padding: 34px;
  text-align: center;
  cursor: pointer;
  background: var(--ink-2);
  transition:
    border-color 0.18s ease,
    background 0.18s ease;
  text-transform: none;
  letter-spacing: 0;
}
.drop.over {
  border-color: var(--violet);
  background: var(--violet-glow);
}
.drop-inner {
  display: flex;
  flex-direction: column;
  gap: 8px;
  align-items: center;
}
.di {
  font-size: 1.7rem;
  color: var(--violet-2);
}
.dt {
  font-size: 1rem;
  color: var(--paper);
}
.ds {
  font-size: 0.74rem;
  color: var(--muted);
}
.filebar {
  display: flex;
  align-items: center;
  gap: 14px;
  font-size: 0.8rem;
  padding: 10px 14px;
  background: var(--ink-2);
  border: 1px solid var(--line-soft);
  border-radius: var(--radius-sm);
}
.fn {
  color: var(--paper);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.fs {
  color: var(--muted);
}
.fr {
  margin-left: auto;
  color: var(--teal-2);
}
.bar {
  position: relative;
  height: 26px;
  background: var(--ink-2);
  border: 1px solid var(--line-soft);
  border-radius: 999px;
  overflow: hidden;
}
.bar-fill {
  height: 100%;
  background: linear-gradient(90deg, var(--violet), var(--teal));
  transition: width 0.1s linear;
}
.bar-lbl {
  position: absolute;
  inset: 0;
  display: grid;
  place-items: center;
  font-size: 0.72rem;
  color: var(--paper);
}
.rows {
  display: flex;
  flex-direction: column;
  border: 1px solid var(--line-soft);
  border-radius: var(--radius-sm);
  overflow: hidden;
}
.row {
  display: grid;
  grid-template-columns: 128px 1fr auto;
  gap: 12px;
  align-items: center;
  padding: 9px 13px;
  border-bottom: 1px solid var(--line-soft);
  background: var(--ink-1);
}
.row.matched {
  box-shadow: inset 3px 0 var(--teal);
}
.row.matched .alg {
  color: var(--teal-2);
}
.row:last-child {
  border-bottom: none;
}
.row:nth-child(even) {
  background: var(--ink-2);
}
.alg {
  font-size: 0.76rem;
  color: var(--violet-2);
}
.row .hex {
  font-size: 0.72rem;
}
.mini {
  font-family: var(--font-mono);
  font-size: 0.68rem;
  color: var(--dim);
  background: var(--ink-3);
  border: 1px solid var(--line);
  border-radius: 6px;
  padding: 3px 8px;
  cursor: pointer;
}
.mini:hover {
  color: var(--teal-2);
  border-color: var(--teal);
}
.err {
  color: #ff9c9c;
  font-size: 0.82rem;
  margin: 0;
}
@media (max-width: 620px) {
  .controls {
    grid-template-columns: 1fr;
  }
  .filebar {
    flex-wrap: wrap;
  }
  .row {
    grid-template-columns: 1fr auto;
  }
  .row .hex {
    grid-row: 2;
    grid-column: 1 / -1;
    overflow-wrap: anywhere;
  }
}
</style>
