<script setup>
import { useClipboard } from '../../lib/useClipboard.js';
const props = defineProps({ text: String, prefix: { type: String, default: '$' } });
const { copied, copyError, copy } = useClipboard(() => props.text);
</script>

<template>
  <button class="chip" @click="copy(text)" :title="copyError || `Copy: ${text}`">
    <span class="pfx" v-if="prefix">{{ prefix }}</span>
    <span class="txt">{{ text }}</span>
    <span class="ind" role="status" :class="{ err: copyError }">{{ copyError ? 'copy failed' : copied ? '✓ copied' : '⧉' }}</span>
  </button>
</template>

<style scoped>
.chip {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  font-family: var(--font-mono);
  font-size: 0.84rem;
  padding: 11px 15px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--line);
  background: var(--ink-2);
  color: var(--paper);
  cursor: pointer;
  transition:
    border-color 0.16s ease,
    transform 0.16s ease;
}
.chip:hover {
  border-color: var(--teal);
  transform: translateY(-1px);
}
.pfx {
  color: var(--muted);
}
.txt {
  user-select: text;
}
.ind.err {
  color: #ff9c9c;
}
.ind {
  color: var(--teal);
  font-size: 0.76rem;
}
</style>
