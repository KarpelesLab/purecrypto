import { onBeforeUnmount, ref } from 'vue';
import { generatePem } from './purecrypto.js';
import { runWorker } from './runWorker.js';

export function useKeyGeneration() {
  const busy = ref(false);
  let pending = null;

  function cancel() {
    pending?.abort();
  }
  onBeforeUnmount(cancel);

  async function generate(kind, param, request) {
    cancel();
    if (kind !== 'rsa' || typeof Worker === 'undefined') {
      return generatePem(kind, param, request);
    }
    const job = new AbortController();
    pending = job;
    busy.value = true;
    try {
      return await runWorker({ kind, param, request }, job.signal);
    } finally {
      if (pending === job) {
        pending = null;
        busy.value = false;
      }
    }
  }

  return { generate, busy, cancel };
}
