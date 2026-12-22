import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const root = join(import.meta.dir, '..');
const distDir = join(root, 'dist');
mkdirSync(distDir, { recursive: true });

// 1. Bundle Web Worker to self-contained IIFE string
const workerBuild = await Bun.build({
  entrypoints: [join(root, 'src/worker/analyzer.worker.ts')],
  target: 'browser',
  format: 'iife',
  minify: true,
});

if (!workerBuild.success) {
  console.error('Worker build failed:', workerBuild.logs);
  process.exit(1);
}
const workerCode = await workerBuild.outputs[0].text();

// 2. Bundle UI main script, injecting inlined worker code
const uiBuild = await Bun.build({
  entrypoints: [join(root, 'src/ui/main.ts')],
  target: 'browser',
  format: 'iife',
  minify: true,
  define: {
    __LOG_LENS_WORKER_CODE__: JSON.stringify(workerCode),
  },
});

if (!uiBuild.success) {
  console.error('UI build failed:', uiBuild.logs);
  process.exit(1);
}
let uiCode = await uiBuild.outputs[0].text();
// Prevent accidental closing </script> inside inline script tags
uiCode = uiCode.replace(/<\/script/gi, '<\\/script');

// 3. Inline CSS + JS into HTML shell
const css = readFileSync(join(root, 'src/ui/styles.css'), 'utf8');
const htmlTpl = readFileSync(join(root, 'src/ui/index.html'), 'utf8');
const finalHtml = htmlTpl
  .replace('/*__LOG_LENS_CSS__*/', () => css)
  .replace('/*__LOG_LENS_JS__*/', () => uiCode);

const outMain = join(distDir, 'log-lens.html');
const outIndex = join(distDir, 'index.html');
writeFileSync(outMain, finalHtml, 'utf8');
writeFileSync(outIndex, finalHtml, 'utf8');

const kb = (Buffer.byteLength(finalHtml, 'utf8') / 1024).toFixed(1);
const workerKb = (Buffer.byteLength(workerCode, 'utf8') / 1024).toFixed(1);
console.log(`Built dist/log-lens.html & dist/index.html (${kb} KB single-file offline bundle, worker ${workerKb} KB)`);
