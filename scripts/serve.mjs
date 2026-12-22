import { existsSync, readFileSync } from 'node:fs';
import { extname, join } from 'node:path';

const distDir = join(import.meta.dir, '..', 'dist');
const port = Number(process.env.PORT || 5188);
const host = process.env.HOST || '127.0.0.1';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.md': 'text/markdown; charset=utf-8',
};

const server = Bun.serve({
  hostname: host,
  port,
  fetch(req) {
    const url = new URL(req.url);
    const reqPath = url.pathname === '/' ? '/index.html' : url.pathname;
    const safePath = join(distDir, reqPath.replace(/\.\./g, ''));
    if (existsSync(safePath)) {
      const ext = extname(safePath);
      return new Response(readFileSync(safePath), {
        headers: {
          'content-type': MIME[ext] || 'application/octet-stream',
          'cache-control': 'no-store',
        },
      });
    }
    return new Response('Not Found', { status: 404 });
  },
});

console.log(`log-lens offline workbench running at http://${server.hostname}:${server.port}`);
