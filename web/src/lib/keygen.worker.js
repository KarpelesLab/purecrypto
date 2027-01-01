import { load, generatePem } from './purecrypto.js';

self.onmessage = async ({ data }) => {
  try {
    await load(data.module);
    self.postMessage({ result: generatePem(data.kind, data.param, data.request) });
  } catch (e) {
    self.postMessage({ error: String(e.message || e), status: e.status });
  }
};
