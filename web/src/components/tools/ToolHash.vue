<script setup>
import { ref, computed, watch } from 'vue';
import { state, pc } from '../../store.js';

const algos = computed(() => (state.status === 'ready' ? pc.supportedHashes() : []));
const alg = ref(pc.HASH.SHA256);
const encoding = ref('utf8');
const format = ref('hex');
const input = ref('The quick brown fox jumps over the lazy dog');
const upper = ref(false);
const expected = ref('');

function parse(s) {
  if (encoding.value === 'utf8') return pc.utf8(s);
  if (encoding.value === 'hex') return pc.fromHex(s);
  return pc.fromBase64(s, encoding.value === 'base64url');
}

// Changing display options or pasting an expected digest should never
// run the hash again. Only retain the digest and the decoded input size.
const result = computed(() => {
  if (state.status !== 'ready') return {};
  try {
    const data = parse(input.value);
    return { digest: pc.digest(alg.value, data), bytes: data.length };
  } catch (e) {
    return { error: String(e.message || e) };
  }
});

const shown = computed(() => {
  const { digest } = result.value;
  if (!digest) return '';
  if (format.value === 'hex') {
    const hex = pc.toHex(digest);
    return upper.value ? hex.toUpperCase() : hex;
  }
  // Fixed-size digests are at most 64 bytes.
  const b64 = btoa(String.fromCharCode(...digest));
  return format.value === 'base64' ? b64 : b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
});

const comparison = computed(() => {
  const { digest } = result.value;
  if (!digest || !expected.value.trim()) return '';
  try {
    const bytes = format.value === 'hex'
      ? pc.fromHex(expected.value) : pc.fromBase64(expected.value, format.value === 'base64url');
    return bytes.length === digest.length && bytes.every((v, i) => v === digest[i])
      ? 'Digest matches.' : 'Digest does not match.';
  } catch (e) {
    return String(e.message || e);
  }
});

const copied = ref(false);
const copyError = ref('');
watch(shown, () => { copied.value = false; copyError.value = ''; });
async function copy() {
  const value = shown.value;
  try {
    await navigator.clipboard.writeText(value);
    if (value !== shown.value) return;
    copyError.value = '';
    copied.value = true;
    setTimeout(() => (copied.value = false), 1200);
  } catch {
    if (value === shown.value) copyError.value = 'Clipboard unavailable. Select the digest to copy it manually.';
  }
}
</script>

<template>
  <div class="tool">
    <div class="controls">
      <div class="ctl">
        <label for="hash-alg">Algorithm</label>
        <select id="hash-alg" v-model.number="alg">
          <option v-for="h in algos" :key="h.id" :value="h.id">{{ h.name }}</option>
        </select>
      </div>
      <div class="ctl">
        <label for="hash-input-format">Input as</label>
        <select id="hash-input-format" v-model="encoding">
          <option value="utf8">UTF-8 text</option>
          <option value="hex">Hex</option>
          <option value="base64">Base64</option>
          <option value="base64url">Base64url</option>
        </select>
      </div>
      <div class="ctl">
        <label for="hash-output-format">Digest as</label>
        <select id="hash-output-format" v-model="format">
          <option value="hex">Hex</option>
          <option value="base64">Base64</option>
          <option value="base64url">Base64url</option>
        </select>
      </div>
    </div>

    <div>
      <label for="hash-input">Input <span v-if="result.digest" id="hash-size">· {{ result.bytes }} {{ result.bytes === 1 ? 'byte' : 'bytes' }}</span></label>
      <textarea id="hash-input" v-model="input" rows="4" spellcheck="false"
        :aria-invalid="!!result.error" aria-describedby="hash-error"></textarea>
    </div>

    <div class="result">
      <div class="result-head">
        <span class="tag public">digest</span>
        <div class="meta mono">
          <label class="chk" v-if="format === 'hex'"><input type="checkbox" v-model="upper" /> uppercase</label>
          <span v-if="result.digest">{{ result.digest.length * 8 }}-bit</span>
          <button class="mini" v-if="shown" @click="copy">{{ copied ? '✓' : 'copy' }}</button>
        </div>
      </div>
      <p v-if="result.error" id="hash-error" role="alert" class="err mono">{{ result.error }}</p>
      <code v-else class="hex public digest">{{ shown || '—' }}</code>
      <p v-if="copyError" role="alert" class="err mono">{{ copyError }}</p>
    </div>
    <div>
      <label for="hash-expected">Expected digest (optional)</label>
      <input id="hash-expected" v-model="expected" type="text" autocomplete="off" spellcheck="false"
        :placeholder="'Paste ' + format + ' to compare'" aria-describedby="hash-comparison" />
      <span id="hash-comparison" class="mono" role="status">{{ comparison }}</span>
    </div>
  </div>
</template>

<style scoped>
.tool {
  display: flex;
  flex-direction: column;
  gap: 18px;
}
.controls {
  display: flex;
  gap: 14px;
}
.ctl {
  flex: 1;
  min-width: 0;
}
#hash-comparison {
  color: var(--dim);
  font-size: 0.82rem;
}
.result {
  background: var(--ink);
  border: 1px solid var(--line-soft);
  border-radius: var(--radius-sm);
  padding: 15px;
}
.result-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
  flex-wrap: wrap;
}
.meta {
  display: flex;
  align-items: center;
  gap: 14px;
  font-size: 0.74rem;
  color: var(--muted);
}
.chk {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin: 0;
  text-transform: none;
  letter-spacing: 0;
  cursor: pointer;
}
.chk input {
  accent-color: var(--violet);
}
.digest {
  font-size: 0.92rem;
  line-height: 1.7;
}
.mini {
  font-family: var(--font-mono);
  font-size: 0.7rem;
  color: var(--dim);
  background: var(--ink-3);
  border: 1px solid var(--line);
  border-radius: 6px;
  padding: 3px 9px;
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
@media (max-width: 520px) {
  .controls {
    flex-direction: column;
  }
}
</style>
