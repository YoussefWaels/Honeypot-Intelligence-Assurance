import { afterEach, describe, expect, it, vi } from 'vitest';
import type pg from 'pg';
import { runCheck, type AssuranceCheck, type CheckOutcome } from '../src/modules/assurance/checks.js';
import { labInstances } from '../src/modules/assurance/lab.js';
import {
  AssuranceError,
  instanceSchema,
  overallResult,
  type Assessment,
  type CheckResult,
  type CheckStatus,
  type HoneypotInstance,
} from '../src/modules/assurance/model.js';
import { AssuranceRepository } from '../src/modules/assurance/repository.js';
import { AssuranceService } from '../src/modules/assurance/service.js';

const lab = labInstances[0]!;
const check = (id: string, run: AssuranceCheck['run'], timeoutMs?: number): AssuranceCheck => ({
  id,
  category: 'health',
  run,
  timeoutMs,
});
const passing = (id: string): AssuranceCheck =>
  check(id, async () => ({ status: 'Passed', evidence: { observed: true } }));

/** Mirrors the repository's completion rules without a database. */
function memory(instances: readonly HoneypotInstance[] = [lab]) {
  const stored = new Map<string, Assessment>();
  const id = '3d6f0a52-0b7c-4b7e-9d53-2f0f5b1c7a10';
  const repository = {
    list: vi.fn(async () => [...instances]),
    isRemoved: vi.fn(async (_instanceId: string) => false),
    find: vi.fn(async (wanted: string) => instances.find((i) => i.instanceId === wanted) ?? null),
    start: vi.fn(async (instanceId: string, _maximumMs: number) => {
      stored.set(id, {
        assessmentId: id,
        instanceId,
        startedAt: 'start',
        completedAt: null,
        state: 'running',
        overallResult: null,
        checks: [],
      });
      return id;
    }),
    record: vi.fn(async (assessmentId: string, result: CheckResult) => {
      stored.get(assessmentId)!.checks.push(result);
    }),
    complete: vi.fn(async (assessmentId: string, overall: CheckStatus, _expected: number) => {
      Object.assign(stored.get(assessmentId)!, { state: 'completed', completedAt: 'end', overallResult: overall });
      return true;
    }),
    interrupt: vi.fn(async (assessmentId: string) => {
      stored.get(assessmentId)!.state = 'interrupted';
    }),
    get: vi.fn(async (assessmentId: string) => stored.get(assessmentId) ?? null),
  };
  return { repository, stored, id };
}
afterEach(() => vi.useRealTimers());

describe('instance registry', () => {
  it('accepts the laboratory instances and rejects invalid or secret-bearing definitions', () => {
    for (const instance of labInstances) expect(instanceSchema.parse(instance)).toEqual(instance);
    const connection = lab.connection,
      service = lab.expectedServices[0]!;
    for (const change of [
      { instanceId: '' },
      { instanceId: 'a b' },
      { name: '' },
      { name: 'user:password@host' },
      { honeypotType: 'dionaea' },
      { managementMode: 'unknown' },
      { sourceId: '../x' },
      { password: 'x' },
      { connection: { ...connection, token: 'x' } },
      { connection: { ...connection, host: 'https://user:secret@host' } },
      { connection: { ...connection, host: 'user@host' } },
      { expectedServices: [] },
      { expectedServices: [{ ...service, port: 0 }] },
      { expectedServices: [{ ...service, password: 'x' }] },
      { expectedServices: [service, service] },
      { expectedServices: [service, { ...service, name: 'other' }] },
    ]) {
      expect(instanceSchema.safeParse({ ...lab, ...change }).success, JSON.stringify(change)).toBe(false);
    }
  });
  it('registers once, repeats without change and refuses a different definition', async () => {
    const rows: HoneypotInstance[] = [];
    let removed = false;
    const query = vi.fn(async (sql: string, values: unknown[]) => {
      if (sql.startsWith('INSERT')) {
        if (rows.some((r) => r.instanceId === values[0] || r.sourceId === values[4])) return { rowCount: 0, rows: [] };
        rows.push({
          instanceId: values[0],
          name: values[1],
          honeypotType: values[2],
          managementMode: values[3],
          sourceId: values[4],
          connection: JSON.parse(values[5] as string),
          expectedServices: JSON.parse(values[6] as string),
        } as HoneypotInstance);
        return { rowCount: 1, rows: [{}] };
      }
      if (sql.startsWith('UPDATE')) {
        const returned = removed;
        removed = false;
        return { rowCount: returned ? 1 : 0, rows: [] };
      }
      const found = rows.filter((r) => r.instanceId === values[0]);
      return { rowCount: found.length, rows: found };
    });
    const repository = new AssuranceRepository({ query } as unknown as Pick<pg.Pool, 'query'>);
    expect(await repository.register(lab)).toBe('registered');
    expect(await repository.register(lab)).toBe('unchanged');
    removed = true;
    expect(await repository.register(lab)).toBe('registered');
    expect(await repository.register(lab)).toBe('unchanged');
    await expect(repository.register({ ...lab, name: 'Changed' })).rejects.toThrow('different definition');
    await expect(repository.register({ ...lab, instanceId: 'second' })).rejects.toThrow('different definition');
    expect(rows).toEqual([lab]);
    const calls = query.mock.calls.length;
    const secret = { ...lab, password: 'synthetic-secret' };
    await expect(repository.register(secret)).rejects.toThrow(/^Invalid instance definition$/);
    expect(query.mock.calls).toHaveLength(calls);
  });
});

describe('overall result', () => {
  it('passes only when every check passed', () => {
    expect(overallResult([])).toBe('Not Assessed');
    expect(overallResult(['Passed', 'Passed'])).toBe('Passed');
    expect(overallResult(['Passed', 'Not Assessed'])).toBe('Not Assessed');
    expect(overallResult(['Not Assessed', 'Warning', 'Passed'])).toBe('Warning');
    expect(overallResult(['Warning', 'Failed', 'Not Assessed'])).toBe('Failed');
  });
});

describe('check execution', () => {
  it('records errors, timeouts and unusable results as Not Assessed and continues', async () => {
    vi.useFakeTimers();
    let signal: AbortSignal | undefined;
    const { repository } = memory();
    const service = new AssuranceService(repository, [
      check('throws', async () => {
        throw new Error('password=synthetic-secret');
      }),
      check('throws-early', () => {
        throw new Error('synthetic-secret');
      }),
      check(
        'hangs',
        (context) => {
          signal = context.signal;
          return new Promise(() => {});
        },
        1000,
      ),
      check('garbage', async () => ({ status: 'Great', evidence: {} }) as unknown as CheckOutcome),
      check('unsupported-pass', async () => ({ status: 'Passed', evidence: {} })),
      passing('last'),
    ]);
    const work = service.assess('cowrie-lab');
    await vi.advanceTimersByTimeAsync(1000);
    const result = await work;
    expect(result.checks.map((c) => [c.checkId, c.status, c.evidence.reason])).toEqual([
      ['throws', 'Not Assessed', 'check_error'],
      ['throws-early', 'Not Assessed', 'check_error'],
      ['hangs', 'Not Assessed', 'timeout'],
      ['garbage', 'Not Assessed', 'invalid_result'],
      ['unsupported-pass', 'Not Assessed', 'invalid_result'],
      ['last', 'Passed', undefined],
    ]);
    expect(signal!.aborted).toBe(true);
    expect(result).toMatchObject({ state: 'completed', overallResult: 'Not Assessed' });
    expect(repository.complete).toHaveBeenCalledWith(result.assessmentId, 'Not Assessed', 6);
    expect(JSON.stringify(result)).not.toContain('synthetic-secret');
    for (const c of result.checks) expect(Date.parse(c.endedAt)).toBeGreaterThanOrEqual(Date.parse(c.startedAt));
  });
  it('redacts secrets from evidence and recommendations without changing the status', async () => {
    const result = await runCheck(
      check('leaky', async () => ({
        status: 'Failed',
        recommendation: 'Use password: synthetic-secret',
        evidence: {
          db_password: 'synthetic-secret',
          url: 'amqp://user:synthetic-secret@host',
          header: 'Basic c3ludGhldGljLXNlY3JldA==',
          list: ['ok', 'token=synthetic-secret'],
          key: '-----BEGIN PRIVATE KEY-----',
          password_login_enabled: true,
          host: 'cowrie',
          nul: 'a\0b',
        },
      })),
      lab,
    );
    expect(result).toMatchObject({
      status: 'Failed',
      recommendation: '[redacted]',
      evidence: {
        db_password: '[redacted]',
        url: '[redacted]',
        header: '[redacted]',
        list: ['ok', '[redacted]'],
        key: '[redacted]',
        password_login_enabled: true,
        host: 'cowrie',
        nul: 'a\ufffdb',
      },
    });
  });
  it('gives each check its own copy of the instance', async () => {
    const instance = structuredClone(lab);
    await runCheck(
      check('mutates', async (context) => {
        context.instance.connection.host = 'changed';
        return { status: 'Warning', evidence: {} };
      }),
      instance,
    );
    expect(instance).toEqual(lab);
  });
  it('rejects invalid or duplicate check definitions', () => {
    const { repository } = memory();
    for (const checks of [
      [passing('same'), passing('same')],
      [passing('Bad Id')],
      [{ ...passing('a'), timeoutMs: 0 }],
      [{ ...passing('a'), timeoutMs: Infinity }],
    ]) {
      expect(() => new AssuranceService(repository, checks)).toThrow('Invalid check definition');
    }
  });
});

describe('assessments', () => {
  it('assesses only registered instances', async () => {
    const { repository } = memory();
    const service = new AssuranceService(repository, []);
    for (const id of ['unknown', '', "x' OR true --"])
      await expect(service.assess(id)).rejects.toThrow('Instance is not registered');
    expect(repository.start).not.toHaveBeenCalled();
    for (const id of ['not-a-uuid', '7a0a4d0e-6b43-4f0f-8a53-9d3a5a0b1c2d'])
      await expect(service.getAssessment(id)).rejects.toBeInstanceOf(AssuranceError);
  });
  it('begins an assessment so its ID can be used first, then runs it once', async () => {
    const { repository } = memory();
    const service = new AssuranceService(repository, [passing('only')]);
    const { assessmentId, instance } = await service.begin('cowrie-lab', 1000);
    expect(instance).toEqual(lab);
    expect(repository.start).toHaveBeenCalledWith('cowrie-lab', 71_000);
    expect(await service.run(assessmentId)).toMatchObject({ state: 'completed', overallResult: 'Passed' });
    await expect(service.run(assessmentId)).rejects.toThrow('not waiting to run');
    await expect(service.begin('unknown')).rejects.toThrow('Instance is not registered');
  });
  it('leaves a stopped assessment interrupted without an overall result', async () => {
    const { repository } = memory();
    const stop = new AbortController(),
      later = vi.fn();
    const service = new AssuranceService(repository, [
      passing('first'),
      check('stopped', () => {
        stop.abort();
        return new Promise(() => {});
      }),
      check('never', later),
    ]);
    const result = await service.assess('cowrie-lab', stop.signal);
    expect(result).toMatchObject({ state: 'interrupted', overallResult: null, completedAt: null });
    expect(result.checks.map((c) => c.checkId)).toEqual(['first']);
    expect(later).not.toHaveBeenCalled();
    expect(repository.complete).not.toHaveBeenCalled();
  });
  it('does not complete when stopped during the last check, when recording fails or when the database refuses completion', async () => {
    const stop = new AbortController();
    const last = memory();
    expect(
      (
        await new AssuranceService(last.repository, [
          check('last', async () => {
            stop.abort();
            return { status: 'Passed', evidence: { a: 1 } };
          }),
        ]).assess('cowrie-lab', stop.signal)
      ).state,
    ).toBe('interrupted');
    const failing = memory();
    failing.repository.record.mockRejectedValue(new Error('offline'));
    await expect(new AssuranceService(failing.repository, [passing('a')]).assess('cowrie-lab')).rejects.toThrow(
      'offline',
    );
    expect(failing.stored.get(failing.id)).toMatchObject({ state: 'interrupted', overallResult: null });
    const expired = memory();
    expired.repository.complete.mockResolvedValue(false);
    expect(await new AssuranceService(expired.repository, [passing('a')]).assess('cowrie-lab')).toMatchObject({
      state: 'interrupted',
      overallResult: null,
    });
  });
});
