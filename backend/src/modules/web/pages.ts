import { readdirSync, readFileSync } from 'node:fs';
import { extname, join } from 'node:path';
import type { RequestHandler } from 'express';

const TYPES: Readonly<Record<string, string>> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
};
/** Only this server's own files, and no inline scripts or styles. */
export const PAGE_POLICY = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "connect-src 'self'",
  "font-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

export type Pages = ReadonlyMap<string, { type: string; content: Buffer }>;
/** Reads the built frontend once, so a request can never name a file on disk. */
export function loadPages(directory: string): Pages {
  const pages = new Map<string, { type: string; content: Buffer }>();
  for (const entry of readdirSync(directory, { recursive: true, withFileTypes: true })) {
    const type = TYPES[extname(entry.name)];
    if (!entry.isFile() || !type) continue;
    const path = join(entry.parentPath, entry.name);
    pages.set(path.slice(directory.length).replaceAll('\\', '/').replace(/^\/*/, '/'), {
      type,
      content: readFileSync(path),
    });
  }
  if (!pages.has('/index.html')) throw new Error('The built frontend has no index.html');
  return pages;
}

/** Serves the files, and the application for any other address that a browser opens as a page. */
export function servePages(pages: Pages): RequestHandler {
  return (request, response, next) => {
    const { method, path } = request;
    if ((method !== 'GET' && method !== 'HEAD') || /^\/api(\/|$)/i.test(path)) {
      next();
      return;
    }
    const file = pages.get(path),
      opened = !path.startsWith('/assets/') && (request.headers.accept ?? '').includes('text/html');
    const page = file ?? (opened ? pages.get('/index.html') : undefined);
    if (!page) {
      next();
      return;
    }
    response.set({
      'Content-Type': page.type,
      'Content-Security-Policy': PAGE_POLICY,
      'Cross-Origin-Opener-Policy': 'same-origin',
    });
    // The names of these files contain a hash of their content.
    if (file && path.startsWith('/assets/')) response.set('Cache-Control', 'public, max-age=31536000, immutable');
    response.send(page.content);
  };
}
