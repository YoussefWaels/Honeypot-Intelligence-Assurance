import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createWebApp } from '../src/modules/web/app.js';
import { loadPages, PAGE_POLICY } from '../src/modules/web/pages.js';

const HOST = '127.0.0.1:3100',
  HTML = 'text/html,application/xhtml+xml';
let directory = '',
  app: ReturnType<typeof createWebApp>;
beforeAll(() => {
  directory = mkdtempSync(join(tmpdir(), 'hia-pages-'));
  mkdirSync(join(directory, 'pages', 'assets'), { recursive: true });
  for (const [name, content] of [
    ['pages/index.html', '<!doctype html><title>app</title>'],
    ['pages/assets/index-abc.js', 'export {}'],
    ['pages/assets/index-abc.js.map', '{}'],
    ['outside.html', 'outside'],
  ] as const)
    writeFileSync(join(directory, name), content);
  app = createWebApp({
    services: {} as never,
    users: { findForSignIn: vi.fn() },
    sessions: { create: vi.fn(), peek: vi.fn(async () => null), use: vi.fn(async () => null), end: vi.fn() },
    limiter: { begin: vi.fn(), succeeded: vi.fn() } as never,
    origins: [`http://${HOST}`],
    ready: async () => true,
    pages: loadPages(join(directory, 'pages')),
    log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  });
});
afterAll(() => {
  rmSync(directory, { recursive: true });
});
const get = (path: string, accept = '*/*') => request(app).get(path).set('Host', HOST).set('Accept', accept);

describe('frontend pages', () => {
  it('serves the application for every page address, with a strict policy and no caching', async () => {
    for (const path of ['/', '/events', '/honeypots/cowrie-lab', '/honeypots/name.with.dots', '/apiary']) {
      const response = await get(path, HTML)
        .expect(200)
        .expect('Content-Type', 'text/html; charset=utf-8')
        .expect('Cache-Control', 'no-store')
        .expect('X-Content-Type-Options', 'nosniff')
        .expect('X-Frame-Options', 'DENY');
      expect(response.text).toContain('<title>app</title>');
      expect(response.headers['content-security-policy']).toBe(PAGE_POLICY);
      expect(response.headers['set-cookie']).toBeUndefined();
    }
    expect(PAGE_POLICY).toContain("font-src 'self';");
    expect(PAGE_POLICY).not.toMatch(/unsafe|https?:|\*|data:/);
  });
  it('caches only files with a content hash', async () => {
    await get('/assets/index-abc.js')
      .expect(200, 'export {}')
      .expect('Content-Type', 'text/javascript; charset=utf-8')
      .expect('Cache-Control', /immutable/);
    await get('/index.html').expect(200).expect('Cache-Control', 'no-store');
  });
  it('never answers an API address with a page', async () => {
    await get('/api/v1/overview', HTML).expect(401, { error: 'unauthenticated' });
    for (const path of ['/api', '/api/', '/api/v2/x', '/API/x'])
      await get(path, HTML)
        .expect(404, { error: 'not_found' })
        .expect('Content-Security-Policy', /^default-src 'none'; frame-ancestors/);
    await get('/health', HTML).expect(200, { status: 'ok' });
  });
  it('gives no page for missing files, other methods or paths outside the directory', async () => {
    await get('/assets/missing.js', HTML).expect(404);
    await get('/missing.js').expect(404);
    await get('/assets/index-abc.js.map').expect(404);
    await request(app).post('/').set('Host', HOST).set('Accept', HTML).expect(404);
    for (const path of [
      '/../outside.html',
      '/%2e%2e/outside.html',
      '/assets/..%2f..%2foutside.html',
      '/..%5coutside.html',
    ])
      expect((await get(path)).text).not.toContain('outside');
  });
  it('checks the host name first', async () => {
    await request(app).get('/').set('Host', 'evil.example').set('Accept', HTML).expect(421);
  });
  it('refuses to start without a built frontend', () => {
    expect(() => loadPages(join(directory, 'pages', 'assets'))).toThrow();
  });
});
