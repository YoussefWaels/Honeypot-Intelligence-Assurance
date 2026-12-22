import { afterEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { AnalysisProcessor } from '../src/modules/intelligence/automatic.js';
import { createWorkerHealth } from '../src/modules/messaging/health.js';
afterEach(() => vi.useRealTimers());
describe('automatic analysis lifecycle', () => {
  it('retries a failure independently and reports recovery', async () => {
    vi.useFakeTimers();
    const store = { processOne: vi.fn().mockRejectedValueOnce(new Error('private payload')).mockResolvedValue(false) };
    const log = { warn: vi.fn(), info: vi.fn() };
    const processor = new AnalysisProcessor(store, log);
    processor.start(); await vi.advanceTimersByTimeAsync(0);
    expect(processor.getStatus()).toBe('backoff');
    expect(log.warn).toHaveBeenCalledWith('Automatic analysis unavailable; retrying');
    await vi.advanceTimersByTimeAsync(5000);
    expect(processor.getStatus()).toBe('ready');
    await processor.close(); expect(processor.getStatus()).toBe('stopped');
  });
  it('bounds batches and continues on the next timer', async () => {
    vi.useFakeTimers();
    const store = { processOne: vi.fn().mockResolvedValue(true) };
    const processor = new AnalysisProcessor(store, { warn: vi.fn(), info: vi.fn() });
    processor.start(); await vi.advanceTimersByTimeAsync(0);
    expect(store.processOne).toHaveBeenCalledTimes(25);
    await vi.advanceTimersByTimeAsync(100);
    expect(store.processOne).toHaveBeenCalledTimes(50);
    await processor.close();
  });
  it('reports analysis separately from ingestion readiness', async () => {
    const health = createWorkerHealth(() => 'ready', async () => true, () => 'backoff');
    expect((await request(health).get('/ready')).status).toBe(200);
    expect((await request(health).get('/analysis')).body).toEqual({ analysis: 'backoff' });
  });
});
