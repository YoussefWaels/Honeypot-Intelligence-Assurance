import { describe, expect, it } from 'vitest';
import { instanceSchema } from '../src/modules/assurance/model.js';
import { labInstances } from '../src/modules/assurance/lab.js';
import { createReport } from '../src/modules/assurance/management.js';
import type { CheckStatus } from '../src/modules/assurance/model.js';
import type { HoneypotOperation } from '../src/modules/honeypots/operations.js';
import {
  instanceFrom,
  MAX_ADDED_HONEYPOTS,
  newInstanceId,
  TEMPLATES,
  templateByKey,
} from '../src/modules/honeypots/templates.js';
import { honeypotStatus } from '../src/modules/web/honeypots.js';

const NOW = Date.parse('2026-12-23T12:00:00Z'),
  ID = '11111111-1111-4111-8111-111111111111',
  lab = labInstances[0]!;
const operation = (
  action: HoneypotOperation['action'],
  finishedAt: string | null,
  state: HoneypotOperation['state'] = 'succeeded',
): HoneypotOperation => ({
  operationId: ID,
  instanceId: lab.instanceId,
  action,
  template: null,
  name: null,
  requestedAt: '2026-12-23T09:00:00.000Z',
  startedAt: '2026-12-23T09:00:01.000Z',
  finishedAt,
  state,
  reason: null,
});
const report = (completedAt: string, status: CheckStatus) =>
  createReport(
    {
      assessmentId: ID,
      instanceId: lab.instanceId,
      startedAt: completedAt,
      completedAt,
      state: 'completed',
      overallResult: status,
      checks: ['health.honeypot-container', 'health.expected-services'].map((checkId) => ({
        checkId,
        category: 'health',
        status,
        startedAt: completedAt,
        endedAt: completedAt,
        evidence: { a: 1 },
        recommendation: null,
      })),
    },
    lab,
  );

describe('honeypot templates', () => {
  it('offers the four approved kinds of server, and room for two more honeypots', () => {
    expect(MAX_ADDED_HONEYPOTS).toBe(2);
    expect(
      TEMPLATES.map(({ key, title, honeypotType, services }) => [
        key,
        title,
        honeypotType,
        services.map(({ name, port }) => `${name}/${port}`),
      ]),
    ).toEqual([
      ['ssh-server', 'SSH server', 'cowrie', ['ssh/2222']],
      ['web-server', 'Web server', 'opencanary', ['http/8080']],
      ['file-server', 'File server', 'opencanary', ['ftp/2121']],
      ['web-and-file-server', 'Web and file server', 'opencanary', ['http/8080', 'ftp/2121']],
    ]);
    expect(templateByKey('constructor')).toBeUndefined();
  });
  it('defines a valid honeypot with its own source and network from a template and a name', () => {
    for (const template of TEMPLATES) {
      const instanceId = newInstanceId(template);
      expect(instanceId).toMatch(new RegExp(`^${template.key}-[0-9a-f]{4}$`));
      const instance = instanceFrom(template, instanceId, 'Reception (first floor)');
      expect(instanceSchema.parse(instance)).toEqual(instance);
      expect(instance).toMatchObject({
        instanceId,
        sourceId: instanceId,
        name: 'Reception (first floor)',
        managementMode: 'managed',
        connection: { host: instanceId, network: instanceId },
      });
    }
  });
});

describe('status after a start or stop', () => {
  it('is stopped once stopped, however long ago and whatever an assessment of the stopped honeypot found', () => {
    const stop = operation('stop', '2026-12-01T10:00:00.000Z');
    expect(honeypotStatus(null, NOW, stop)).toMatchObject({
      status: 'stopped',
      statusReason: 'operation',
      statusAsOf: stop.finishedAt,
    });
    expect(honeypotStatus(report('2026-12-23T11:00:00.000Z', 'Failed'), NOW, stop)).toMatchObject({
      status: 'stopped',
      latestAssessment: { overallResult: 'Failed' },
    });
    expect(honeypotStatus(report('2026-11-30T11:00:00.000Z', 'Passed'), NOW, stop).status).toBe('stopped');
  });
  it('is available again if a newer assessment found it running', () => {
    expect(
      honeypotStatus(report('2026-12-23T11:00:00.000Z', 'Passed'), NOW, operation('stop', '2026-12-23T10:00:00.000Z')),
    ).toMatchObject({ status: 'available', statusReason: 'assessed' });
  });
  it('is available after a start, until a newer assessment or a day has passed', () => {
    for (const action of ['create', 'start', 'restart'] as const) {
      expect(
        honeypotStatus(
          report('2026-12-23T09:00:00.000Z', 'Failed'),
          NOW,
          operation(action, '2026-12-23T10:00:00.000Z'),
        ),
      ).toMatchObject({ status: 'available', statusReason: 'operation', statusAsOf: '2026-12-23T10:00:00.000Z' });
    }
    expect(
      honeypotStatus(report('2026-12-23T11:00:00.000Z', 'Failed'), NOW, operation('start', '2026-12-23T10:00:00.000Z'))
        .status,
    ).toBe('unavailable');
    expect(honeypotStatus(null, NOW, operation('start', '2026-12-20T10:00:00.000Z'))).toMatchObject({
      status: 'unknown',
      statusReason: 'outdated',
    });
  });
});
