import { describe, expect, it } from 'vitest';
import request from 'supertest';
import { createWorkerHealth } from '../src/modules/messaging/health.js';

describe('worker health reporting', () => {
  it('distinguishes liveness, dependency failure and worker states', async () => {
    for (const state of ['connecting', 'backoff', 'paused', 'stopped']) {
      const app = createWorkerHealth(() => state, async () => true);
      const ready = await request(app).get('/ready');
      expect(ready.status).toBe(503); expect(ready.body.worker).toBe(state);
      expect((await request(app).get('/health')).status).toBe(200);
    }
    const unavailable = createWorkerHealth(() => 'ready', async () => { throw new Error('offline'); });
    expect((await request(unavailable).get('/ready')).body).toEqual({ status: 'unavailable', database: 'unavailable', worker: 'ready' });
    const ready = createWorkerHealth(() => 'ready', async () => true);
    expect((await request(ready).get('/ready')).status).toBe(200);
  });
});
