// Compare C function names, including APIs the smoke tests never call.
// Native inputs use GNU nm. The wasm path only needs Node.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const header = readFileSync(new URL('../../include/purecrypto.h', import.meta.url), 'utf8')
  .replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, '');
const declarations = new Set([...header.matchAll(/\b(pc_\w+)\s*\(/g)].map((match) => match[1]));
if (!declarations.size) throw new Error('No C function declarations found');
if (process.argv.length < 3) throw new Error('Pass at least one .so, .a or .wasm file');

function functions(file) {
  if (file.endsWith('.wasm')) {
    const module = new WebAssembly.Module(readFileSync(file));
    return WebAssembly.Module.exports(module)
      .filter(({ kind, name }) => kind === 'function' && name.startsWith('pc_'))
      .map(({ name }) => name);
  }
  const mode = file.endsWith('.so') ? '-D' : '-g';
  const symbols = execFileSync('nm', [mode, '--defined-only', '--', file], {
    encoding: 'utf8', maxBuffer: 16 * 1024 * 1024,
  });
  return [...symbols.matchAll(/\s[TW] (pc_\w+)$/gm)].map((match) => match[1]);
}

for (const file of process.argv.slice(2)) {
  const exported = new Set(functions(file));
  const missing = [...declarations].filter((name) => !exported.has(name));
  const extra = [...exported].filter((name) => !declarations.has(name));
  if (missing.length || extra.length) {
    if (missing.length) console.error(file, 'missing exports', missing.sort());
    if (extra.length) console.error(file, 'missing declarations', extra.sort());
    process.exitCode = 1;
  } else {
    console.log(file, exported.size, 'C function names match purecrypto.h');
  }
}
