const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname);
const port = Number(process.env.PORT) || 4173;
const types = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

http.createServer((req, res) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { Allow: 'GET, HEAD' }).end('Method not allowed');
    return;
  }

  let pathname;
  try {
    pathname = decodeURIComponent((req.url || '/').split('?')[0]);
  } catch {
    res.writeHead(400).end('Bad request');
    return;
  }

  if (pathname === '/') pathname = '/index.html';
  const segments = pathname.split('/').filter(Boolean);
  if (segments.some(seg => seg.startsWith('.'))) {
    res.writeHead(403).end('Forbidden');
    return;
  }

  const file = path.resolve(root, '.' + pathname);
  const rel = path.relative(root, file);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    res.writeHead(403).end('Forbidden');
    return;
  }

  fs.stat(file, (statErr, stats) => {
    if (statErr || !stats.isFile()) {
      res.writeHead(404).end('Not found');
      return;
    }
    const headers = { 'Content-Type': types[path.extname(file).toLowerCase()] || 'application/octet-stream' };
    if (req.method === 'HEAD') {
      res.writeHead(200, headers).end();
      return;
    }
    fs.readFile(file, (readErr, data) => {
      if (readErr) {
        res.writeHead(404).end('Not found');
        return;
      }
      res.writeHead(200, headers).end(data);
    });
  });
}).listen(port, '127.0.0.1', () => console.log(`Prompt Fort at http://127.0.0.1:${port}`));

