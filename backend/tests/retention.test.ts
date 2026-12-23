import { afterEach, describe, expect, it, vi } from 'vitest';
import { RetentionProcessor } from '../src/modules/retention/worker.js';

afterEach(() => vi.useRealTimers());
const log = () => ({ info: vi.fn(), warn: vi.fn() });
const RUN = '11111111-1111-4111-8111-111111111111';

describe('automatic deletion', () => {
  it('does nothing while no deletion is due, and looks again every minute', async () => {
    vi.useFakeTimers();
    const store = { begin: vi.fn(async () => null), deleteBatch: vi.fn() },
      processor = new RetentionProcessor(store, log());
    processor.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(store.begin).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(store.begin).toHaveBeenCalledTimes(2);
    expect(store.deleteBatch).not.toHaveBeenCalled();
    await processor.close();
  });
  it('deletes in batches until nothing is left, and logs only the number', async () => {
    vi.useFakeTimers();
    const store = {
        begin: vi.fn(async (): Promise<string | null> => null).mockResolvedValueOnce(RUN),
        deleteBatch: vi
          .fn(async () => 0)
          .mockResolvedValueOnce(500)
          .mockResolvedValueOnce(20),
      },
      l = log();
    const processor = new RetentionProcessor(store, l);
    processor.start();
    await vi.advanceTimersByTimeAsync(1000);
    expect(store.deleteBatch.mock.calls).toEqual([[RUN], [RUN], [RUN]]);
    expect(l.info).toHaveBeenCalledExactlyOnceWith('Automatic deletion finished: 520 old events deleted');
    await processor.close();
  });
  it('tries again after a failure without repeating the warning', async () => {
    vi.useFakeTimers();
    const store = {
        begin: vi.fn(async () => {
          throw new Error('private');
        }),
        deleteBatch: vi.fn(),
      },
      l = log(),
      processor = new RetentionProcessor(store, l);
    processor.start();
    await vi.advanceTimersByTimeAsync(180_000);
    expect(store.begin.mock.calls.length).toBeGreaterThan(2);
    expect(l.warn).toHaveBeenCalledExactlyOnceWith('Automatic deletion unavailable; retrying');
    await processor.close();
  });
  it('stops between batches when the worker stops', async () => {
    vi.useFakeTimers();
    const store = { begin: vi.fn(async () => RUN), deleteBatch: vi.fn(async () => 500) },
      processor = new RetentionProcessor(store, log());
    processor.start();
    await vi.advanceTimersByTimeAsync(0);
    const closing = processor.close();
    await vi.advanceTimersByTimeAsync(1000);
    await closing;
    const calls = store.deleteBatch.mock.calls.length;
    await vi.advanceTimersByTimeAsync(120_000);
    expect(store.deleteBatch).toHaveBeenCalledTimes(calls);
  });
});
