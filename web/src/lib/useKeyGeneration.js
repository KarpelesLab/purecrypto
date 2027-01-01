import { onBeforeUnmount, ref } from 'vue';
import * as pc from './purecrypto.js';

// RSA can take seconds. A dedicated worker lets us cancel the computation
// immediately, even while it's inside a synchronous WebAssembly call.
export function useKeyGeneration() {
  const busy = ref(false);
  let pending = null;

  function cancel() {
    pending?.(null);
  }
  onBeforeUnmount(cancel);

  function generate(kind, param, request) {
    cancel();
    if (kind !== 'rsa' || typeof Worker === 'undefined') {
      return pc.generatePem(kind, param, request);
    }
    const worker = new Worker(new URL('./keygen.worker.js', import.meta.url), { type: 'module' });
    busy.value = true;
    return new Promise((resolve, reject) => {
      function finish(result, error) {
        if (pending !== finish) return;
        pending = null;
        busy.value = false;
        worker.terminate();
        if (error) reject(error);
        else resolve(result);
      }
      pending = finish;
      worker.onmessage = ({ data }) => {
        if (data.error) {
          finish(null, data.status ? new pc.PcError(data.status) : new Error(data.error));
        } else {
          finish(data.result);
        }
      };
      worker.onerror = worker.onmessageerror = () => finish(null, new Error('Key generation worker failed.'));
      try {
        worker.postMessage({ module: pc.compiledModule, kind, param, request });
      } catch (e) {
        finish(null, e);
      }
    });
  }

  return { generate, busy, cancel };
}
