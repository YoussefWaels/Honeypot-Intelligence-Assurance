import { describe, expect, it, vi } from 'vitest';
import type pg from 'pg';
import { PublicationConflictError } from '../src/modules/database/repository.js';
import { permanentRejection, QuarantineRepository } from '../src/modules/messaging/quarantine.js';

describe('message quarantine', () => {
  it('classifies only permanent data errors and conflicts', () => {
    expect(permanentRejection(new PublicationConflictError())).toBe('publication_conflict');
    expect(permanentRejection({ code: '22P05' })).toBe('unpersistable_envelope');
    // Connection, shutdown, permission, missing table, resource, serialization and unknown failures are retried.
    for (const code of ['ECONNREFUSED', '08006', '57P01', '42501', '42P01', '53100', '40001', undefined]) {
      expect(permanentRejection(Object.assign(new Error('failure'), { code }))).toBeUndefined();
    }
    expect(permanentRejection(new Error('Query read timeout'))).toBeUndefined();
    expect(permanentRejection(null)).toBeUndefined();
  });
  it('keeps exact bytes, extracts available identifiers and hashes each delivery consistently', async () => {
    const query = vi.fn().mockResolvedValue({ rows: [] });
    const repository = new QuarantineRepository({ query } as unknown as Pick<pg.Pool, 'query'>);
    const content = Buffer.from('{"eventId":"id\\u0000","sourceId":"s","sourceType":7}');
    const binary = Buffer.from([0xff, 0x00, 0x7b]);
    await repository.quarantine({ content, messageId: 'm', reason: 'invalid_envelope' });
    await repository.quarantine({ content, messageId: 'm', reason: 'invalid_envelope' });
    await repository.quarantine({ content, messageId: undefined, reason: 'invalid_envelope' });
    await repository.quarantine({ content: binary, messageId: undefined, reason: 'invalid_envelope' });
    const values = query.mock.calls.map((call) => call[1] as unknown[]);
    expect(values[0]!.slice(1)).toEqual(['invalid_envelope', 'm', 'id\ufffd', 's', null, content]);
    expect(values[1]![0]).toEqual(values[0]![0]);
    expect(values[2]![0]).not.toEqual(values[0]![0]);
    expect(values[3]!.slice(2)).toEqual([null, null, null, null, binary]);
  });
});
