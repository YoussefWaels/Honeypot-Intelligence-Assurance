import { describe, expect, it, vi } from 'vitest';
import type pg from 'pg';
import {
  DetectionRepository,
  detectFailedAuthentication,
  ruleSettingsSchema,
} from '../src/modules/intelligence/detection.js';

const settings = { enabled: true, threshold: 5, windowSeconds: 60 };
function event(id: string, seconds: number, sourceIp = '192.0.2.1', instanceId = 'a') {
  return {
    publicationId: id,
    sourceIp,
    instanceId,
    honeypotType: 'cowrie',
    time: String(seconds),
    timeMicros: String(BigInt(seconds) * 1000000n),
  };
}
describe('repeated failed authentication rule', () => {
  it('enforces settings bounds and types', () => {
    for (const input of [
      { ...settings, threshold: 1 },
      { ...settings, threshold: 101 },
      { ...settings, threshold: 2.5 },
      { ...settings, windowSeconds: 0 },
      { ...settings, windowSeconds: 86401 },
      { ...settings, enabled: 'true' },
      { ...settings, extra: true },
    ]) {
      expect(ruleSettingsSchema.safeParse(input).success).toBe(false);
    }
  });
  it('requires the exact threshold and excludes the upper time boundary', () => {
    const rows = [event('1', 0), event('2', 10), event('3', 20), event('4', 30)];
    expect(detectFailedAuthentication(rows, settings)).toEqual([]);
    expect(detectFailedAuthentication([...rows, event('5', 59)], settings)[0]!.evidenceIds).toEqual([
      '1',
      '2',
      '3',
      '4',
      '5',
    ]);
    expect(detectFailedAuthentication([...rows, event('5', 60)], settings)).toEqual([]);
  });
  it('keeps different source IPs and instances separate and respects disabled revisions', () => {
    const rows = [
      event('1', 0),
      event('2', 1),
      event('3', 2),
      event('4', 3, '192.0.2.2'),
      event('5', 4, '192.0.2.1', 'b'),
    ];
    expect(detectFailedAuthentication(rows, settings)).toEqual([]);
    expect(
      detectFailedAuthentication(
        Array.from({ length: 5 }, (_, i) => event(String(i), i)),
        { ...settings, enabled: false },
      ),
    ).toEqual([]);
  });
  it('uses anchored, non-overlapping windows and the first threshold evidence', () => {
    const rows = Array.from({ length: 8 }, (_, i) => event(String(i), i * 10));
    expect(detectFailedAuthentication(rows, settings).map((x) => x.evidenceIds)).toEqual([['0', '1', '2', '3', '4']]);
  });
  it('rolls back the alert if an evidence insert fails', async () => {
    const rows = Array.from({ length: 5 }, (_, i) => event(`00000000-0000-4000-8000-00000000000${i}`, i));
    const query = vi.fn(async (sql: string) => {
      if (sql.startsWith('SELECT enabled')) return { rowCount: 1, rows: [settings] };
      if (sql.startsWith('WITH selected')) return { rows };
      if (sql.startsWith('INSERT INTO hia.detection_alerts')) return { rowCount: 1, rows: [] };
      if (sql.startsWith('INSERT INTO hia.detection_alert_evidence')) throw new Error('insert failed');
      return { rows: [] };
    });
    const release = vi.fn();
    const pool = { connect: vi.fn().mockResolvedValue({ query, release }) } as unknown as Pick<pg.Pool, 'connect'>;
    const repo = new DetectionRepository(pool);
    await expect(
      repo.evaluate({
        revisionId: '00000000-0000-4000-8000-000000000001',
        filters: { scope: 'all', from: '2032-01-01T00:00:00Z', to: '2032-01-02T00:00:00Z' },
      }),
    ).rejects.toThrow('insert failed');
    expect(query.mock.calls.map((call) => call[0])).toContain('ROLLBACK');
    expect(query.mock.calls.map((call) => call[0])).not.toContain('COMMIT');
    expect(release).toHaveBeenCalledOnce();
  });
});
