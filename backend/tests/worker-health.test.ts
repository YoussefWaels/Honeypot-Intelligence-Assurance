import { describe, expect, it } from 'vitest';
import request from 'supertest';
import { createWorkerHealth } from '../src/modules/messaging/health.js';

describe('worker health reporting', () => {
  it('distinguishes liveness, dependency failure and worker states', async () => {
    for (const state of ['connecting', 'backoff', 'paused', 'stopped']) {
      const app = createWorkerHealth(
        () => state,
        async () => true,
      );
      const ready = await request(app).get('/ready');
      expect(ready.status).toBe(503);
      expect(ready.body.worker).toBe(state);
      expect((await request(app).get('/health')).status).toBe(200);
    }
    const unavailable = createWorkerHealth(
      () => 'ready',
      async () => {
        throw new Error('offline');
      },
    );
    expect((await request(unavailable).get('/ready')).body).toEqual({
      status: 'unavailable',
      database: 'unavailable',
      worker: 'ready',
    });
    const ready = createWorkerHealth(
      () => 'ready',
      async () => true,
    );
    expect((await request(ready).get('/ready')).status).toBe(200);
  });
  it('reports the quarantine count and is unready when it cannot be read', async () => {
    const counted = await request(
      createWorkerHealth(
        () => 'ready',
        async () => true,
        undefined,
        async () => 3,
      ),
    ).get('/ready');
    expect(counted.status).toBe(200);
    expect(counted.body.quarantined).toBe(3);
    const missing = await request(
      createWorkerHealth(
        () => 'ready',
        async () => true,
        undefined,
        async () => {
          throw new Error('missing');
        },
      ),
    ).get('/ready');
    expect(missing.status).toBe(503);
    expect(missing.body).toMatchObject({ database: 'unavailable', quarantined: null });
  });
});
