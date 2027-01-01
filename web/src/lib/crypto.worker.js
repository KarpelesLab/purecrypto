import { load, generatePem } from './purecrypto.js';
import { hashStream } from './hashStream.js';

self.onmessage = async ({ data }) => {
  try {
    await load(data.module);
    const result = data.file
      ? await hashStream(data.file, data.algorithms, (progress) => self.postMessage({ progress }))
      : generatePem(data.kind, data.param, data.request);
    self.postMessage({ result });
  } catch (e) {
    self.postMessage({ error: String(e.message || e), status: e.status });
  }
};
