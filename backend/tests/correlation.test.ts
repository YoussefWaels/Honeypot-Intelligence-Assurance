import { describe, expect, it, vi } from 'vitest';
import type pg from 'pg';
import { CorrelationRepository, groupCorrelations } from '../src/modules/intelligence/correlation.js';

const base = { scope: 'all' as const, from: '2030-01-01T00:00:00Z', to: '2030-01-02T00:00:00Z' };
function event(id: string, seconds: number, instanceId: string, sourceIp = '192.0.2.1') {
  return {
    publicationId: id,
    time: `2030-01-01T00:00:${String(seconds).padStart(2, '0')}.000000Z`,
    timeMicros: String(BigInt(seconds) * 1000000n),
    instanceId,
    honeypotType: instanceId === 'a' ? 'cowrie' : 'opencanary',
    category: instanceId === 'a' ? 'connection' : 'authentication',
    protocol: instanceId === 'a' ? null : 'http',
    sourceIp,
  };
}
describe('correlation', () => {
  it('groups cross-instance evidence by IP in anchored half-open windows without chaining', () => {
    const groups = groupCorrelations(
      [
        event('1', 0, 'a'),
        event('2', 5, 'b'),
        event('3', 9, 'a'),
        event('4', 10, 'b'),
        event('5', 14, 'a'),
        event('6', 15, 'b', '192.0.2.2'),
      ],
      10,
    );
    expect(groups).toHaveLength(2);
    expect(groups.map((g) => g.evidence.map((e) => e.publicationId))).toEqual([
      ['1', '2', '3'],
      ['4', '5'],
    ]);
    expect(groups[0]).toMatchObject({
      eventCount: 3,
      sourceIp: '192.0.2.1',
      categories: ['authentication', 'connection'],
      protocols: ['http'],
      instances: [
        { instanceId: 'a', honeypotType: 'cowrie' },
        { instanceId: 'b', honeypotType: 'opencanary' },
      ],
    });
    expect(groups[0]!.summary).toContain('potentially related');
  });
  it('validates parameters and binds all user filters', async () => {
    const query = vi.fn().mockResolvedValue({ rows: [] });
    const repo = new CorrelationRepository({ query } as unknown as Pick<pg.Pool, 'query'>);
    for (const options of [
      { filters: { scope: 'all' }, windowSeconds: 1 },
      { filters: base, windowSeconds: 0 },
      { filters: base, windowSeconds: 86401 },
      { filters: { ...base, sourceIps: ['invalid'] }, windowSeconds: 1 },
      { filters: { ...base, to: '2030-03-01T00:00:00Z' }, windowSeconds: 1 },
    ]) {
      await expect(repo.correlate(options as Parameters<typeof repo.correlate>[0])).rejects.toThrow();
    }
    const instanceIds = ["x' OR true --"];
    expect(await repo.correlate({ filters: { ...base, instanceIds }, windowSeconds: 10 })).toEqual({
      scope: 'all',
      correlations: [],
    });
    expect(query.mock.calls[0]![0]).not.toContain(instanceIds[0]);
    expect(query.mock.calls[0]![1][3]).toEqual(instanceIds);
  });
  it('rejects oversized selections instead of returning incomplete correlations', async () => {
    const query = vi.fn().mockResolvedValue({ rows: Array.from({ length: 5001 }, () => ({})) });
    const repo = new CorrelationRepository({ query } as unknown as Pick<pg.Pool, 'query'>);
    await expect(repo.correlate({ filters: base, windowSeconds: 10 })).rejects.toThrow('exceeds 5000');
  });
});
