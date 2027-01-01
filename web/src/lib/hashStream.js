import { multiHash } from './purecrypto.js';

// Read once regardless of the algorithm count. A browser worker can be
// terminated directly. The inline path also supports cancelling a pending
// read, even if the reader finishes after the replacement has started.
export async function hashStream(file, algorithms, onProgress, signal) {
  if (signal?.aborted) return null;
  const hash = multiHash(algorithms);
  let reader;
  function cancel() {
    hash.dispose();
    reader?.cancel().catch(() => {});
  }
  try {
    reader = file.stream().getReader();
    signal?.addEventListener('abort', cancel);
    let bytes = 0;
    let percent = -1;
    for (;;) {
      const { done, value } = await reader.read();
      if (signal?.aborted) return null;
      if (done) break;
      hash.updateChunk(value);
      bytes += value.byteLength;
      // Bound progress messages even for files with many small chunks.
      const ratio = file.size ? bytes / file.size : 1;
      const next = Math.floor(100 * ratio);
      if (next !== percent) {
        percent = next;
        onProgress(ratio);
      }
    }
    if (bytes !== file.size) throw new Error(`Incomplete file read. Expected ${file.size} bytes, received ${bytes}.`);
    return hash.finish();
  } catch (e) {
    if (signal?.aborted) return null;
    cancel();
    throw e;
  } finally {
    signal?.removeEventListener('abort', cancel);
    hash.dispose();
    reader?.releaseLock();
  }
}
