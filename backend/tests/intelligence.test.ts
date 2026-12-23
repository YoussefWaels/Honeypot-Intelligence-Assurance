import { describe, expect, it, vi } from 'vitest';
import { analysisFilterSchema } from '../src/modules/intelligence/filters.js';
import { IntelligenceRepository } from '../src/modules/intelligence/repository.js';
import type pg from 'pg';
import { z } from 'zod';
import { selectedEventsSql } from '../src/modules/intelligence/selection.js';

describe('analysis filters', () => {
  it('requires explicit scope and rejects invalid inputs', () => {
    for (const input of [
      {},
      { scope: 'all', sourceIps: ['bad'] },
      { scope: 'all', categories: [] },
      { scope: 'all', from: '2026-01-02T00:00:00Z', to: '2026-01-01T00:00:00Z' },
      { scope: 'all', from: '2026-01-01' },
      { scope: 'all', unexpected: true },
    ]) {
      expect(analysisFilterSchema.safeParse(input).success).toBe(false);
    }
  });
  it('uses valid UUIDs for the documented controlled-event exclusions', () => {
    const ids = [...selectedEventsSql.matchAll(/'([^']+)'::uuid/g)].map((match) => match[1]);
    expect(ids).toHaveLength(6);
    for (const id of ids) expect(z.uuid().safeParse(id).success).toBe(true);
  });
  it('accepts combined filters and binds input rather than interpolating it', async () => {
    const query = vi.fn().mockResolvedValue({ rows: [{ total: '0', uniqueSourceIps: '0', breakdown: [] }] });
    const repository = new IntelligenceRepository({ query } as unknown as Pick<pg.Pool, 'query'>);
    const filters = {
      scope: 'exclude-known-test' as const,
      from: '2026-01-01T00:00:00Z',
      to: '2026-01-02T00:00:00Z',
      sourceIps: ['192.0.2.1'],
      instanceIds: ["x' OR true --"],
      honeypotTypes: ['cowrie'],
      categories: ['connection' as const],
      services: ['ssh'],
    };
    expect(await repository.statistics(filters)).toEqual({
      scope: filters.scope,
      total: '0',
      uniqueSourceIps: '0',
      breakdown: [],
    });
    expect(query.mock.calls[0]![0]).not.toContain(filters.instanceIds[0]);
    expect(query.mock.calls[0]![1][3]).toEqual(filters.instanceIds);
  });
});
