import { compiledModule, PcError } from './purecrypto.js';

// A dedicated worker can be stopped in the middle of a synchronous wasm
// operation. Cancellation resolves to null and discards queued messages.
export function runWorker(task, signal, onProgress) {
  if (signal.aborted) return Promise.resolve(null);
  const worker = new Worker(new URL('./crypto.worker.js', import.meta.url), { type: 'module' });
  return new Promise((resolve, reject) => {
    let done = false;
    const cancel = () => finish(null);
    function finish(result, error) {
      if (done) return;
      done = true;
      signal.removeEventListener('abort', cancel);
      worker.terminate();
      if (error) reject(error);
      else resolve(result);
    }
    signal.addEventListener('abort', cancel);
    worker.onmessage = ({ data }) => {
      if (done) return;
      if (data.progress !== undefined) {
        onProgress?.(data.progress);
      } else if (data.error !== undefined) {
        finish(null, data.status ? new PcError(data.status) : new Error(data.error));
      } else {
        finish(data.result);
      }
    };
    worker.onerror = worker.onmessageerror = () => finish(null, new Error('WebAssembly worker failed.'));
    try {
      worker.postMessage({ ...task, module: compiledModule });
    } catch (e) {
      finish(null, e);
    }
  });
}
