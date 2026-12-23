import { once } from 'node:events';
import { type Server } from 'node:http';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';

describe('HTTP application', () => {
  let server: Server;

  beforeAll(async () => {
    server = createApp().listen(0, '127.0.0.1');
    await once(server, 'listening');
  });

  afterAll(async () => {
    await server[Symbol.asyncDispose]();
  });

  it('returns a healthy status as JSON', async () => {
    const response = await request(server).get('/health');

    expect(response.status).toBe(200);
    expect(response.headers['content-type']).toMatch(/application\/json/);
    expect(response.body).toEqual({ status: 'ok' });
  });

  it.each(['get', 'post'] as const)('returns a JSON 404 for an unknown %s route', async (method) => {
    const response = await request(server)[method]('/unknown');

    expect(response.status).toBe(404);
    expect(response.headers['content-type']).toMatch(/application\/json/);
    expect(response.body).toEqual({ error: 'Not found' });
  });
});

describe('database readiness', () => {
  it('reports readiness only when the database check succeeds', async () => {
    expect((await request(createApp({ databaseReady: async () => true })).get('/ready')).status).toBe(200);
    const failed = await request(
      createApp({
        databaseReady: async () => {
          throw new Error('offline');
        },
      }),
    ).get('/ready');
    expect(failed.status).toBe(503);
    expect(failed.body).toEqual({ status: 'unavailable', database: 'unavailable' });
    expect((await request(createApp()).get('/ready')).status).toBe(503);
    expect((await request(createApp()).get('/health')).status).toBe(200);
  });
});
