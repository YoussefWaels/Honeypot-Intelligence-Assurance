import type pg from 'pg';
import { describe, expect, it, vi } from 'vitest';
import { describeCheck, EXPECTED_CHECKS } from '../src/modules/assurance/check-catalog.js';
import { createCollectionChecks } from '../src/modules/assurance/collection-checks.js';
import { labInstances } from '../src/modules/assurance/lab.js';
import {
  AssessmentRequestRepository,
  AssuranceManagement,
  compareReports,
  createReport,
  formatReport,
  REPORT_NOTE,
  type AssessmentRequest,
} from '../src/modules/assurance/management.js';
import {
  AssuranceError,
  overallResult,
  type Assessment,
  type CheckResult,
  type CheckStatus,
} from '../src/modules/assurance/model.js';
import { createPlatformChecks } from '../src/modules/assurance/platform-checks.js';
import { AssuranceService } from '../src/modules/assurance/service.js';
import { AssuranceRepository } from '../src/modules/assurance/repository.js';
import { honeypotStatus } from '../src/modules/web/honeypots.js';

const lab = labInstances[0]!,
  other = labInstances[1]!;
const ids = [
  '3d6f0a52-0b7c-4b7e-9d53-2f0f5b1c7a10',
  '7a0a4d0e-6b43-4f0f-8a53-9d3a5a0b1c2d',
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222222',
] as const;
const check = (
  checkId: string,
  status: CheckStatus,
  evidence: CheckResult['evidence'] = {},
  recommendation: string | null = null,
): CheckResult => ({
  checkId,
  category: 'pipeline',
  status,
  startedAt: '2026-12-22T12:00:00.000Z',
  endedAt: '2026-12-22T12:00:01.000Z',
  evidence,
  recommendation,
});
const assessment = (assessmentId: string, checks: CheckResult[], change: Partial<Assessment> = {}): Assessment => ({
  assessmentId,
  instanceId: lab.instanceId,
  startedAt: '2026-12-22T12:00:00.000Z',
  completedAt: '2026-12-22T12:00:09.000Z',
  state: 'completed',
  overallResult: overallResult(checks.map((c) => c.status)),
  checks,
  ...change,
});

function management(stored: Assessment[] = []) {
  const pending: AssessmentRequest = {
    requestId: ids[2],
    instanceId: lab.instanceId,
    requestedAt: 'now',
    expiresAt: 'later',
    state: 'pending',
    assessmentId: null,
    startedAt: null,
    completedAt: null,
    overallResult: null,
  };
  const requests = {
    create: vi.fn(async () => pending),
    get: vi.fn(async (id: string) => (id === pending.requestId ? pending : null)),
    latest: vi.fn(async () => pending),
  };
  const repository = {
    list: async () => [...labInstances],
    find: async (id: string) => labInstances.find((i) => i.instanceId === id) ?? null,
    isRemoved: vi.fn(async (_id: string) => false),
    get: async (id: string) => stored.find((a) => a.assessmentId === id) ?? null,
    history: vi.fn(async () => []),
    latestCompleted: vi.fn(async (): Promise<string | null> => stored[0]?.assessmentId ?? null),
  };
  return { requests, repository, service: new AssuranceManagement(repository, requests) };
}

describe('assessment requests', () => {
  it('passes on only a registered instance ID, and stays pending without a runner', async () => {
    const { service, requests } = management();
    for (const id of ['unknown', '', 'cowrie-lab; rm -rf /', '../x'])
      await expect(service.requestAssessment(id)).rejects.toThrow('Instance is not registered');
    expect(requests.create).not.toHaveBeenCalled();
    const request = await service.requestAssessment('cowrie-lab');
    expect(requests.create).toHaveBeenCalledExactlyOnceWith('cowrie-lab');
    expect(await service.getLatestRequest('cowrie-lab')).toBe(request);
    await expect(service.getLatestRequest('unknown')).rejects.toThrow('not registered');
    expect(requests.latest).toHaveBeenCalledExactlyOnceWith('cowrie-lab');
    expect(await service.getRequest(request.requestId)).toMatchObject({ state: 'pending', assessmentId: null });
    for (const id of ['not-a-uuid', ids[3]])
      await expect(service.getRequest(id)).rejects.toBeInstanceOf(AssuranceError);
  });
  it('refuses a removed honeypot, but its history stays readable', async () => {
    const { service, repository, requests } = management([assessment(ids[0], [])]);
    repository.isRemoved.mockResolvedValue(true);
    await expect(service.requestAssessment('cowrie-lab')).rejects.toMatchObject({ kind: 'not_found' });
    expect(requests.create).not.toHaveBeenCalled();
    expect(await service.getReport(ids[0])).toMatchObject({ assessmentId: ids[0], instance: { name: lab.name } });
    const start = vi.fn();
    await expect(new AssuranceService({ ...repository, start } as never, []).begin('cowrie-lab')).rejects.toThrow(
      'removed',
    );
    expect(start).not.toHaveBeenCalled();
  });
  it('returns the existing pending request, and retries if it is claimed in between', async () => {
    const existing = { requestId: ids[2] };
    const query = vi.fn(async (sql: string) =>
      sql.startsWith('INSERT')
        ? { rowCount: 0, rows: [] }
        : sql.startsWith('SELECT request_id')
          ? { rowCount: 1, rows: [{ id: ids[2] }] }
          : { rowCount: 1, rows: [existing] },
    );
    const repository = new AssessmentRequestRepository({ query } as unknown as Pick<pg.Pool, 'query'>);
    expect(await repository.create('cowrie-lab')).toBe(existing);
    query.mockImplementation(async () => ({ rowCount: 0, rows: [] }));
    await expect(repository.create('cowrie-lab')).rejects.toThrow('Try again');
  });
  it('refuses a second running assessment of an instance', async () => {
    const query = vi.fn(async () => ({ rowCount: 0, rows: [] }));
    await expect(
      new AssuranceRepository({ query } as unknown as Pick<pg.Pool, 'query'>).start('cowrie-lab', 1),
    ).rejects.toThrow('already running');
  });
});

describe('assessments that lack expected checks', () => {
  const full = EXPECTED_CHECKS.map((id) => check(id, 'Passed', { a: 1 }));
  it('never count as passed, and name what is missing', () => {
    expect(EXPECTED_CHECKS).toHaveLength(15);
    expect(createReport(assessment(ids[0], full), lab)).toMatchObject({
      overallResult: 'Passed',
      notes: [REPORT_NOTE],
    });
    const report = createReport(assessment(ids[0], full.slice(0, 13)), lab);
    expect(report.overallResult).toBe('Not Assessed');
    expect(report.notes[0]).toBe(
      '2 expected checks are missing from this assessment: Test event collection, Collection gaps. Their results are unknown.',
    );
    expect(
      createReport(assessment(ids[0], [...full.slice(1), check('custom.check', 'Passed')]), lab).overallResult,
    ).toBe('Not Assessed');
  });
  it('keep a failure or warning, and an unfinished assessment has no result', () => {
    for (const status of ['Failed', 'Warning'] as const)
      expect(createReport(assessment(ids[0], [check('pipeline.worker', status)]), lab).overallResult).toBe(status);
    expect(
      createReport(assessment(ids[0], [], { state: 'running', completedAt: null, overallResult: null }), lab)
        .overallResult,
    ).toBeNull();
  });
  it('are not a healthy honeypot', () => {
    expect(
      honeypotStatus(createReport(assessment(ids[0], full.slice(0, 13)), lab), Date.parse('2026-12-22T13:00:00Z'))
        .latestAssessment?.overallResult,
    ).toBe('Not Assessed');
  });
});

describe('reports', () => {
  const mixed = assessment(ids[0], [
    check('pipeline.worker', 'Passed', { worker: 'ready' }),
    check('network.isolation', 'Not Assessed', { reason: 'network_details_missing' }, 'Run it again.'),
    check('pipeline.collector', 'Failed', {
      container: null,
      findings: ['Failed: collector container does not exist'],
    }),
    check('custom.check', 'Warning', { findings: ['Warning: a', 'Warning: b'] }),
  ]);
  it('counts every status and never lets a failure hide checks that were not assessed', () => {
    const report = createReport(mixed, lab);
    expect(report).toMatchObject({
      overallResult: 'Failed',
      counts: { Passed: 1, Failed: 1, Warning: 1, 'Not Assessed': 1 },
      notAssessed: ['network.isolation'],
      instance: { name: lab.name },
    });
    expect(report.notes[0]).toContain('1 check was not assessed');
    expect(report.notes).toContain(REPORT_NOTE);
    expect(report.checks.find((c) => c.status === 'Failed')!.recommendation).toBeTruthy();
    expect(report.checks[1]!.findings).toEqual(['Not assessed: network details missing']);
    const text = formatReport(report);
    for (const part of [
      'Overall result:   Failed',
      '1 Passed, 1 Failed, 1 Warning, 1 Not Assessed',
      '[Not Assessed] Network isolation (network.isolation)',
      'Finding: Failed: collector container does not exist',
      'Recommendation: Run it again.',
      '  Finding: Warning: b',
      'Passing does not prove',
      'worker: ready',
    ])
      expect(text).toContain(part);
    expect(text.indexOf('[Failed]')).toBeLessThan(text.indexOf('[Passed]'));
  });
  it('marks an unfinished assessment and keeps the note on a full pass', () => {
    const running = createReport(
      assessment(ids[0], [], { state: 'interrupted', completedAt: null, overallResult: null }),
      lab,
    );
    expect(running.notes[0]).toContain('interrupted');
    expect(formatReport(running)).toContain('Overall result:   none');
    expect(
      createReport(
        assessment(
          ids[0],
          EXPECTED_CHECKS.map((id) => check(id, 'Passed', { a: 1 })),
        ),
        lab,
      ).notes,
    ).toEqual([REPORT_NOTE]);
  });
  it('describes every check that exists', () => {
    const unused = async (): Promise<never> => {
      throw new Error();
    };
    const input = { snapshot: unused, probe: unused, collection: unused };
    for (const { id } of [
      ...createPlatformChecks({ input, quarantineCount: unused }),
      ...createCollectionChecks({
        input,
        activity: unused,
        repository: { trace: unused, stored: unused, quarantinedSince: unused },
      }),
    ]) {
      expect(describeCheck(id).title, id).not.toBe(id);
    }
    expect(describeCheck('constructor').title).toBe('constructor');
  });
});

describe('comparison and history', () => {
  it('compares each check without ranking unknown results', () => {
    const before = assessment(ids[0], [
      check('a', 'Failed'),
      check('b', 'Passed'),
      check('c', 'Not Assessed'),
      check('d', 'Passed'),
      check('e', 'Warning', { findings: ['x'] }),
      check('old', 'Passed'),
    ]);
    const after = assessment(ids[1], [
      check('a', 'Warning'),
      check('b', 'Failed'),
      check('c', 'Passed'),
      check('d', 'Not Assessed'),
      check('e', 'Warning', { findings: ['y'] }),
      check('new', 'Passed'),
    ]);
    const result = compareReports(createReport(before, lab), createReport(after, lab));
    expect(result.checks.map((c) => [c.checkId, c.change])).toEqual([
      ['a', 'improved'],
      ['b', 'worsened'],
      ['c', 'now assessed'],
      ['d', 'no longer assessed'],
      ['e', 'unchanged'],
      ['old', 'only in earlier'],
      ['new', 'only in later'],
    ]);
    expect(result.checks[4]).toMatchObject({
      findingsChanged: true,
      earlier: { findings: ['x'] },
      later: { findings: ['y'] },
    });
  });
  it('orders assessments by time and refuses other instances or unfinished ones', async () => {
    const first = assessment(ids[0], [check('a', 'Passed')]),
      second = assessment(ids[1], [check('a', 'Failed')], { startedAt: '2026-12-23T12:00:00.000Z' });
    const foreign = assessment(ids[2], [], { instanceId: other.instanceId }),
      running = assessment(ids[3], [], { state: 'running' });
    const { service } = management([first, second, foreign, running]);
    for (const pair of [
      [ids[0], ids[1]],
      [ids[1], ids[0]],
    ] as const)
      expect(await service.compare(pair[0], pair[1])).toMatchObject({
        earlier: { assessmentId: ids[0] },
        checks: [{ change: 'worsened' }],
      });
    await expect(service.compare(ids[0], ids[2])).rejects.toThrow('different instances');
    await expect(service.compare(ids[0], ids[3])).rejects.toThrow('Only completed');
  });
  it('validates pages and reports when there is no result yet', async () => {
    const { service, repository } = management();
    expect(await service.getLatestReport('cowrie-lab')).toBeNull();
    await service.listHistory('cowrie-lab', { limit: 5, before: ids[0] });
    expect(repository.history).toHaveBeenCalledWith('cowrie-lab', 5, ids[0]);
    for (const page of [{ limit: 0 }, { limit: 101 }, { before: 'x' }])
      await expect(service.listHistory('cowrie-lab', page)).rejects.toThrow('Invalid history page');
    await expect(service.listHistory('unknown')).rejects.toThrow('not registered');
  });
});
