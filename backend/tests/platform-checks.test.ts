import { createServer, type AddressInfo, type Server, type Socket } from 'node:net';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCheck, validateChecks } from '../src/modules/assurance/checks.js';
import { fileInput, snapshotSchema, type ContainerSnapshot, type Snapshot } from '../src/modules/assurance/input.js';
import { labInstances } from '../src/modules/assurance/lab.js';
import type { CheckResult } from '../src/modules/assurance/model.js';
import { createPlatformChecks, type PlatformDependencies } from '../src/modules/assurance/platform-checks.js';
import { probePort, UNEXPECTED_PORTS, type ProbeResult } from '../src/modules/assurance/probe.js';

const cowrie = labInstances[0]!,
  canary = labInstances[1]!;
const NOW = Date.parse('2026-12-22T12:00:00.000Z');
const at = (offsetMs = 0): string => new Date(NOW + offsetMs).toISOString();
const box = (name: string, change: Partial<ContainerSnapshot> = {}): ContainerSnapshot => ({
  name,
  status: 'running',
  health: null,
  restartCount: 0,
  oomKilled: false,
  startedAt: at(-1000),
  user: '999:999',
  privileged: false,
  capAdd: [],
  capDrop: ['ALL'],
  noNewPrivileges: true,
  readOnlyRootFilesystem: true,
  networkMode: 'pot',
  pidMode: '',
  publishAllPorts: false,
  deviceCount: 0,
  publishedPorts: [],
  networks: ['pot'],
  mounts: [{ type: 'volume', destination: '/logs', writable: true, kind: 'volume', source: 'logs' }],
  memoryBytes: 1024,
  nanoCpus: 1e8,
  pidsLimit: 10,
  ...change,
});
const mount = (kind: ContainerSnapshot['mounts'][number]['kind'], source: string | null, writable = false) => ({
  type: 'bind',
  destination: '/mnt',
  writable,
  kind,
  source,
});
function healthy(): Snapshot {
  return {
    version: 1,
    capturedAt: at(),
    instanceId: 'cowrie-lab',
    containers: {
      honeypot: box('pot'),
      collector: box('collector', {
        networks: ['ingestion'],
        mounts: [{ type: 'volume', destination: '/logs', writable: false, kind: 'volume', source: 'logs' }],
      }),
      backend: box('backend', { networks: ['ingestion', 'db', 'mq'] }),
      worker: box('worker', { health: 'healthy', networks: ['db', 'mq'] }),
      postgres: box('postgres', { networks: ['db'] }),
      rabbitmq: box('rabbitmq', { networks: ['mq'] }),
    },
    networks: { pot: { internal: true, members: ['pot'] } },
    workerStatus: { worker: 'ready', database: 'ready', analysis: 'ready' },
    sources: [{ id: 'cowrie-lab', type: 'cowrie' }],
  };
}
function probed(): ProbeResult {
  return {
    version: 1,
    instanceId: 'cowrie-lab',
    host: 'cowrie',
    probeAddress: '192.0.2.9',
    startedAt: at(-1000),
    endedAt: at(),
    services: [{ name: 'ssh', port: 2222, outcome: 'open', banner: 'SSH-2.0-synthetic' }],
    unexpectedPorts: UNEXPECTED_PORTS.filter((port) => port !== 2222).map((port) => ({ port, outcome: 'closed' })),
  };
}
async function run(
  change: { snapshot?: (s: Snapshot) => void; probe?: (p: ProbeResult) => void } & Partial<PlatformDependencies> = {},
  instance = cowrie,
): Promise<Record<string, CheckResult>> {
  const snapshot = healthy(),
    probe = probed();
  change.snapshot?.(snapshot);
  change.probe?.(probe);
  const checks = createPlatformChecks({
    input: {
      snapshot: async () => ({ ok: true, value: snapshot }),
      probe: async () => ({ ok: true, value: probe }),
      collection: async () => ({ ok: false, reason: 'missing' }),
    },
    quarantineCount: async () => 0,
    queueStatus: async () => ({ messages: 0, consumers: 1 }),
    ...change,
  });
  validateChecks(checks);
  return Object.fromEntries(
    await Promise.all(checks.map(async (check) => [check.id, (await runCheck(check, instance))!] as const)),
  );
}
const honeypot = (change: Partial<ContainerSnapshot>) => ({
  snapshot: (s: Snapshot) => {
    Object.assign(s.containers.honeypot!, change);
  },
});
const cleanups: Array<() => Promise<unknown>> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0)) await cleanup();
});

describe('platform checks', () => {
  it('passes a healthy honeypot', async () => {
    const results = await run();
    expect(snapshotSchema.safeParse(healthy()).success).toBe(true);
    for (const [id, result] of Object.entries(results)) expect(result.status, id).toBe('Passed');
    expect(results['health.expected-services']!.evidence).toMatchObject({
      probeAddress: '192.0.2.9',
      probeStartedAt: at(-1000),
      probeEndedAt: at(),
    });
    expect(results['configuration.mounts']!.evidence.snapshotCapturedAt).toBe(at());
  });
  it.each<[string, string, Partial<ContainerSnapshot>]>([
    ['health.honeypot-container', 'Failed', { status: 'exited' }],
    ['health.honeypot-container', 'Failed', { status: 'paused' }],
    ['health.honeypot-container', 'Warning', { restartCount: 2 }],
    ['health.honeypot-container', 'Failed', { health: 'unhealthy' }],
    [
      'network.published-ports',
      'Failed',
      { publishedPorts: [{ containerPort: '2222/tcp', hostIp: '', hostPort: '22' }] },
    ],
    [
      'network.published-ports',
      'Warning',
      { publishedPorts: [{ containerPort: '2222/tcp', hostIp: '127.0.0.1', hostPort: '22' }] },
    ],
    ['network.published-ports', 'Failed', { publishAllPorts: true }],
    ['network.isolation', 'Failed', { networks: ['pot', 'db'] }],
    ['network.isolation', 'Failed', { networks: ['mq'] }],
    ['network.isolation', 'Failed', { networkMode: 'host', networks: ['host'] }],
    ['network.isolation', 'Failed', { networkMode: 'container:abc', networks: [] }],
    ['network.isolation', 'Not Assessed', { networks: ['unknown'] }],
    ['configuration.privileges', 'Failed', { privileged: true }],
    ['configuration.privileges', 'Failed', { capAdd: ['CAP_SYS_ADMIN'] }],
    ['configuration.privileges', 'Warning', { capAdd: ['CHOWN'] }],
    ['configuration.privileges', 'Warning', { capDrop: [] }],
    ['configuration.privileges', 'Warning', { noNewPrivileges: false }],
    ['configuration.privileges', 'Failed', { pidMode: 'host' }],
    ...['', '0', '0:0', 'root', 'root:root', ':999'].map((user): [string, string, Partial<ContainerSnapshot>] => [
      'configuration.privileges',
      'Failed',
      { user },
    ]),
    ['configuration.privileges', 'Passed', { user: '1000:0' }],
    ['configuration.mounts', 'Failed', { mounts: [mount('docker-socket', null)] }],
    ['configuration.mounts', 'Failed', { mounts: [mount('system', null)] }],
    ['configuration.mounts', 'Failed', { mounts: [mount('repository', 'infrastructure/postgres/secrets/password')] }],
    ['configuration.mounts', 'Failed', { mounts: [mount('repository', 'infrastructure/cowrie/cowrie.cfg', true)] }],
    ['configuration.mounts', 'Warning', { mounts: [mount('host', null)] }],
    ['configuration.mounts', 'Passed', { mounts: [mount('repository', 'infrastructure/cowrie/cowrie.cfg')] }],
    ['configuration.resource-limits', 'Warning', { memoryBytes: 0 }],
    ['configuration.resource-limits', 'Warning', { pidsLimit: -1 }],
  ])('%s is %s for %o', async (id, status, change) => {
    const result = (await run(honeypot(change)))[id]!;
    expect(result.status).toBe(status);
    if (status === 'Failed' || status === 'Warning') {
      expect(result.evidence.findings).not.toHaveLength(0);
      expect(result.recommendation).toBeTruthy();
    }
  });
  it('fails non-internal networks, warns about neighbours and never passes without the database and broker', async () => {
    expect(
      (
        await run({
          snapshot: (s) => {
            s.networks.pot!.internal = false;
          },
        })
      )['network.isolation']!.status,
    ).toBe('Failed');
    expect(
      (
        await run({
          snapshot: (s) => {
            s.networks.pot!.members.push('stranger');
          },
        })
      )['network.isolation']!.status,
    ).toBe('Warning');
    expect(
      (
        await run({
          snapshot: (s) => {
            s.containers.postgres = null;
          },
        })
      )['network.isolation']!.status,
    ).toBe('Not Assessed');
  });
  it('reports a missing honeypot as failed and its configuration as unassessed', async () => {
    const results = await run({
      snapshot: (s) => {
        s.containers.honeypot = null;
      },
    });
    expect(results['health.honeypot-container']!.status).toBe('Failed');
    for (const id of [
      'network.isolation',
      'network.published-ports',
      'configuration.privileges',
      'configuration.mounts',
      'configuration.resource-limits',
    ])
      expect(results[id]!.status, id).toBe('Not Assessed');
  });
  it('judges expected and unexpected services from the probe', async () => {
    const service = async (change: Partial<ProbeResult['services'][number]>) =>
      (
        await run({
          probe: (p) => {
            Object.assign(p.services[0]!, change);
          },
        })
      )['health.expected-services']!.status;
    for (const outcome of ['closed', 'no_response', 'unresolved'] as const)
      expect(await service({ outcome, banner: null })).toBe('Failed');
    expect(await service({ banner: 'HTTP/1.1 400' })).toBe('Failed');
    expect(await service({ banner: null })).toBe('Failed');
    expect(await service({ outcome: 'error' })).toBe('Not Assessed');
    expect(await service({ port: 1 })).toBe('Not Assessed');
    const ports = async (edit: (p: ProbeResult) => void) =>
      (await run({ probe: edit }))['network.unexpected-services']!;
    const open = await ports((p) => {
      p.unexpectedPorts[0]!.outcome = 'open';
      p.unexpectedPorts[1]!.outcome = 'no_response';
    });
    expect(open.status).toBe('Failed');
    expect(open.evidence.openPorts).toEqual(['21']);
    expect(
      (
        await ports((p) => {
          p.unexpectedPorts[0]!.outcome = 'no_response';
        })
      ).status,
    ).toBe('Not Assessed');
    expect(
      (
        await ports((p) => {
          p.unexpectedPorts.pop();
        })
      ).status,
    ).toBe('Not Assessed');
    const results = await run(
      {
        probe: (p) => {
          p.host = 'opencanary';
          p.services = [
            { name: 'http', port: 8080, outcome: 'open', banner: null },
            { name: 'ftp', port: 2121, outcome: 'open', banner: '220 ready' },
          ];
        },
      },
      canary,
    );
    expect(results['health.expected-services']!.status).toBe('Passed');
  });
  it('checks the source identity and collector', async () => {
    const status = async (id: string, snapshot: (s: Snapshot) => void) => (await run({ snapshot }))[id]!.status;
    expect(
      await status('configuration.source-identity', (s) => {
        s.sources = [];
      }),
    ).toBe('Failed');
    expect(
      await status('configuration.source-identity', (s) => {
        s.sources![0]!.type = 'opencanary';
      }),
    ).toBe('Failed');
    expect(
      await status('configuration.source-identity', (s) => {
        s.sources = null;
      }),
    ).toBe('Not Assessed');
    expect(
      await status('pipeline.collector', (s) => {
        s.containers.collector = null;
      }),
    ).toBe('Failed');
    expect(
      await status('pipeline.collector', (s) => {
        s.containers.collector!.status = 'exited';
      }),
    ).toBe('Failed');
    expect(
      await status('pipeline.collector', (s) => {
        s.containers.collector!.mounts[0]!.source = 'other';
      }),
    ).toBe('Failed');
    expect(
      await status('pipeline.collector', (s) => {
        s.containers.collector!.mounts[0]!.writable = true;
      }),
    ).toBe('Warning');
    expect(
      await status('pipeline.collector', (s) => {
        s.containers.collector!.networks = ['elsewhere'];
      }),
    ).toBe('Failed');
  });
  it('reports paused processing, quarantined messages and unavailable infrastructure', async () => {
    const worker = async (change: Parameters<typeof run>[0]) => (await run(change))['pipeline.worker']!;
    expect(
      (
        await worker({
          snapshot: (s) => {
            s.workerStatus!.worker = 'backoff';
          },
        })
      ).status,
    ).toBe('Failed');
    expect(
      (
        await worker({
          snapshot: (s) => {
            s.workerStatus!.analysis = 'waiting';
          },
        })
      ).status,
    ).toBe('Warning');
    expect(
      (
        await worker({
          snapshot: (s) => {
            s.workerStatus = null;
          },
        })
      ).status,
    ).toBe('Not Assessed');
    expect(
      (
        await worker({
          snapshot: (s) => {
            s.containers.worker!.status = 'exited';
            s.workerStatus = null;
          },
        })
      ).status,
    ).toBe('Failed');
    expect(await worker({ quarantineCount: async () => 3 })).toMatchObject({
      status: 'Warning',
      evidence: { quarantinedMessages: 3 },
    });
    const broken = await run({
      quarantineCount: async () => {
        throw new Error('offline');
      },
    });
    expect(broken['pipeline.postgresql']!.status).toBe('Failed');
    expect(broken['pipeline.worker']!.status).toBe('Not Assessed');
    const broker = async (queueStatus: PlatformDependencies['queueStatus']) =>
      (await run({ queueStatus }))['pipeline.rabbitmq']!.status;
    const failing = (code?: string) => async () => {
      throw Object.assign(new Error('amqp://user:synthetic-secret@host'), { code });
    };
    for (const code of ['ECONNREFUSED', 'EAI_AGAIN', 'ETIMEDOUT']) expect(await broker(failing(code))).toBe('Failed');
    expect(await broker(failing())).toBe('Not Assessed');
    expect(await broker(undefined)).toBe('Not Assessed');
    expect(await broker(async () => ({ messages: 4, consumers: 0 }))).toBe('Failed');
    expect(await broker(async () => ({ messages: 0, consumers: 0 }))).toBe('Warning');
    expect(JSON.stringify(await run({ queueStatus: failing('ECONNREFUSED') }))).not.toContain('synthetic-secret');
  });
});

describe('collected input', () => {
  async function files(snapshot?: unknown, probe?: unknown) {
    const directory = await mkdtemp(join(tmpdir(), 'hia-assurance-'));
    cleanups.push(() => rm(directory, { recursive: true }));
    if (snapshot !== undefined)
      await writeFile(
        join(directory, 'snapshot.json'),
        typeof snapshot === 'string' ? snapshot : JSON.stringify(snapshot),
      );
    if (probe !== undefined) await writeFile(join(directory, 'probe.json'), JSON.stringify(probe));
    return fileInput(directory, () => NOW);
  }
  it('accepts fresh data and rejects missing, invalid, mismatched, stale and future data', async () => {
    const fresh = await files(healthy(), probed());
    expect(await fresh.snapshot('cowrie-lab')).toMatchObject({ ok: true });
    expect(await fresh.probe('cowrie-lab')).toMatchObject({ ok: true });
    expect(await fresh.snapshot('opencanary-lab')).toEqual({ ok: false, reason: 'invalid' });
    const reason = async (value?: unknown) => (await files(value)).snapshot('cowrie-lab');
    expect(await reason()).toEqual({ ok: false, reason: 'missing' });
    for (const bad of ['{broken', 'null', { ...healthy(), version: 2 }])
      expect(await reason(bad)).toEqual({ ok: false, reason: 'invalid' });
    for (const offset of [-5 * 60_000 - 1, 60_001])
      expect(await reason({ ...healthy(), capturedAt: at(offset) })).toEqual({ ok: false, reason: 'stale' });
    expect(await (await files(undefined, { ...probed(), endedAt: at(-600_000) })).probe('cowrie-lab')).toEqual({
      ok: false,
      reason: 'stale',
    });
  });
  it('makes dependent checks Not Assessed, never Passed, and rejects fields outside the allowlist', async () => {
    const leaked = healthy() as unknown as { containers: { honeypot: Record<string, unknown> } };
    leaked.containers.honeypot.env = ['PASSWORD=synthetic-secret'];
    for (const input of [
      await files(),
      await files(leaked),
      await files({ ...healthy(), capturedAt: at(-600_000) }, { ...probed(), endedAt: at(-600_000) }),
    ]) {
      const results = await run({ input });
      for (const [id, result] of Object.entries(results))
        if (!['pipeline.rabbitmq', 'pipeline.postgresql'].includes(id)) expect(result.status, id).toBe('Not Assessed');
      expect(JSON.stringify(results)).not.toContain('synthetic-secret');
    }
  });
});

describe('service probe', () => {
  async function listen(onConnection: (socket: Socket) => void): Promise<number> {
    const server: Server = createServer(onConnection);
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', resolve);
    });
    cleanups.push(
      () =>
        new Promise((resolve) => {
          server.close(resolve);
        }),
    );
    return (server.address() as AddressInfo).port;
  }
  it('reads one sanitized banner line and never sends data', async () => {
    let received = 0;
    const port = await listen((socket) => {
      socket
        .on('data', (d) => {
          received += d.length;
        })
        .on('error', () => {});
      socket.write('SSH-2.0-x\u0000\u001b[31m\r\nsecond line');
    });
    expect(await probePort('127.0.0.1', port, true)).toEqual({ outcome: 'open', banner: 'SSH-2.0-x??[31m' });
    const flood = await listen((socket) => {
      socket.on('error', () => {});
      socket.write('A'.repeat(100_000));
    });
    expect((await probePort('127.0.0.1', flood, true)).banner).toHaveLength(100);
    expect(await probePort('127.0.0.1', port, false)).toEqual({ outcome: 'open', banner: null });
    expect(received).toBe(0);
  });
  it('bounds silent services and reports closed ports', async () => {
    const silent = await listen((socket) => {
      socket.on('error', () => {});
    });
    expect(await probePort('127.0.0.1', silent, true, 1000, 50)).toEqual({ outcome: 'open', banner: null });
    const server = createServer();
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', resolve);
    });
    const { port } = server.address() as AddressInfo;
    await new Promise((resolve) => {
      server.close(resolve);
    });
    expect((await probePort('127.0.0.1', port, false)).outcome).toBe('closed');
  });
});
