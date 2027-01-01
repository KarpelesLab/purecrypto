<script setup>
import { ref } from 'vue';
import { state, initCrypto } from '../store.js';
import ToolHash from './tools/ToolHash.vue';
import ToolHashFile from './tools/ToolHashFile.vue';
import ToolKeygen from './tools/ToolKeygen.vue';
import ToolCsr from './tools/ToolCsr.vue';
import ToolCert from './tools/ToolCert.vue';

const tabs = [
  { id: 'hash', label: 'Hash', desc: 'Digest any input under any algorithm.', comp: ToolHash },
  { id: 'file', label: 'Hash a file', desc: 'Compute and compare digests in one pass.', comp: ToolHashFile },
  { id: 'keygen', label: 'Key generator', desc: 'Generate a private key in any scheme.', comp: ToolKeygen },
  { id: 'csr', label: 'CSR', desc: 'Build or verify a PKCS#10 certificate request.', comp: ToolCsr },
  { id: 'cert', label: 'X.509 analyzer', desc: 'Inspect any certificate in detail.', comp: ToolCert },
];
const active = ref('hash');
const focused = ref(active.value);

// Manual activation keeps files and generated keys intact while exploring
// the tab names. Enter and Space activate the focused native button.
function moveFocus(event, index) {
  if (event.altKey || event.ctrlKey || event.metaKey) return;
  let next;
  switch (event.key) {
    case 'ArrowLeft': next = (index + tabs.length - 1) % tabs.length; break;
    case 'ArrowRight': next = (index + 1) % tabs.length; break;
    case 'Home': next = 0; break;
    case 'End': next = tabs.length - 1; break;
    default: return;
  }
  event.preventDefault();
  document.getElementById('tool-tab-' + tabs[next].id).focus();
}
function activate(id) {
  active.value = id;
  focused.value = id;
}
function leaveTabs(event) {
  if (!event.currentTarget.contains(event.relatedTarget)) focused.value = active.value;
}
</script>

<template>
  <section id="tools" class="section">
    <div class="wrap">
      <div class="section-head">
        <p class="eyebrow">Utilities · nothing leaves your device</p>
        <h2>Tools you'd actually use.</h2>
        <p>
          Real crypto utilities backed by the same WebAssembly build — hash
          anything, generate keys in any scheme (classical or post-quantum), and
          issue certificate requests. All of it runs locally in your browser.
        </p>
      </div>

      <div class="tabs" role="tablist" aria-label="Cryptography tools" @focusout="leaveTabs">
        <button
          v-for="(t, index) in tabs"
          :key="t.id"
          :id="'tool-tab-' + t.id"
          class="tab"
          :class="{ on: active === t.id }"
          role="tab"
          aria-controls="tool-panel"
          :tabindex="focused === t.id ? 0 : -1"
          :aria-selected="active === t.id"
          @focus="focused = t.id"
          @keydown="moveFocus($event, index)"
          @click="activate(t.id)"
        >
          <span class="tl">{{ t.label }}</span>
          <span class="td">{{ t.desc }}</span>
        </button>
      </div>

      <div class="panel toolwrap" id="tool-panel" role="tabpanel"
        :aria-labelledby="'tool-tab-' + active" tabindex="0">
        <div v-if="state.status === 'error'" class="notice err" role="alert">
          The WebAssembly module failed to load, so the tools are unavailable.
          <button class="btn" @click="initCrypto">Retry</button>
        </div>
        <div v-else-if="state.status !== 'ready'" class="notice">
          <span class="spinner"></span> Loading the purecrypto wasm build…
        </div>
        <component v-else :is="tabs.find((t) => t.id === active).comp" :key="active" />
      </div>
    </div>
  </section>
</template>

<style scoped>
.tabs {
  display: grid;
  grid-template-columns: repeat(5, 1fr);
  gap: 10px;
  margin-bottom: 20px;
}
.tab {
  display: flex;
  flex-direction: column;
  gap: 4px;
  text-align: left;
  padding: 14px 16px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--line-soft);
  background: var(--ink-1);
  cursor: pointer;
  transition:
    border-color 0.16s ease,
    transform 0.16s ease;
}
.tab:hover {
  transform: translateY(-2px);
}
.tab.on {
  border-color: var(--violet);
  background: var(--violet-glow);
}
.tl {
  font-family: var(--font-display);
  font-weight: 600;
  font-size: 1.02rem;
  color: var(--paper);
}
.td {
  font-size: 0.78rem;
  color: var(--muted);
}
.toolwrap {
  padding: 26px;
}
.notice {
  display: flex;
  align-items: center;
  gap: 12px;
  font-family: var(--font-mono);
  font-size: 0.85rem;
  color: var(--dim);
  padding: 30px;
  justify-content: center;
}
.notice.err {
  color: #ff9c9c;
  flex-wrap: wrap;
}
.spinner {
  width: 14px;
  height: 14px;
  border-radius: 50%;
  border: 2px solid var(--line);
  border-top-color: var(--violet);
  animation: spin 0.8s linear infinite;
}
@keyframes spin {
  to {
    transform: rotate(360deg);
  }
}
@media (max-width: 760px) {
  .tabs {
    grid-template-columns: repeat(2, 1fr);
  }
}
@media (max-width: 420px) {
  .tabs {
    grid-template-columns: 1fr;
  }
  .td {
    display: none;
  }
}
</style>
