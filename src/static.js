import { readFileSync } from 'node:fs';

const files = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/register', ['index.html', 'text/html; charset=utf-8']],
  ['/login', ['index.html', 'text/html; charset=utf-8']],
  ['/account', ['index.html', 'text/html; charset=utf-8']],
  ['/oauth.html', ['oauth.html', 'text/html; charset=utf-8']],
  ['/oauth.js', ['oauth.js', 'text/javascript; charset=utf-8']],
  ['/action', ['action.html', 'text/html; charset=utf-8']],
  ['/action.js', ['action.js', 'text/javascript; charset=utf-8']],
  ['/admin', ['admin.html', 'text/html; charset=utf-8']],
  ['/admin.js', ['admin.js', 'text/javascript; charset=utf-8']],
  ['/style.css', ['style.css', 'text/css; charset=utf-8']],
  ['/app.js', ['app.js', 'text/javascript; charset=utf-8']]
]);

export function serveStatic(path, res) {
  const entry = files.get(path);
  if (!entry) return false;
  const [name, contentType] = entry;
  const content = readFileSync(new URL('../public/' + name, import.meta.url));
  res.writeHead(200, {
    'Content-Type': contentType,
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
  });
  res.end(content);
  return true;
}
