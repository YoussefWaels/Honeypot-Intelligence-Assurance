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
