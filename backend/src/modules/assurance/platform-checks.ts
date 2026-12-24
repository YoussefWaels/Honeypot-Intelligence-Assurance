import { judge, notAssessed, RERUN, type AssuranceCheck, type CheckOutcome, type Finding } from './checks.js';
import type { AssessmentInput, ContainerSnapshot, Snapshot } from './input.js';
import type { CheckCategory, Evidence, HoneypotInstance } from './model.js';
import { UNEXPECTED_PORTS, type ProbeResult } from './probe.js';

export interface PlatformDependencies {
  input: AssessmentInput;
  /** Uses the restricted application role. */
  quarantineCount(): Promise<number>;
  /** Undefined when no broker configuration is available. */
  queueStatus?: () => Promise<{ messages: number; consumers: number }>;
}

function runtime(c: ContainerSnapshot): Evidence {
  return {
    container: c.name,
    containerStatus: c.status,
    dockerHealth: c.health ?? 'none',
    restartCount: c.restartCount,
    startedAt: c.startedAt,
  };
}
function runtimeFindings(label: string, c: ContainerSnapshot): Finding[] {
  if (c.status !== 'running')
    return [
      [
        'Failed',
        `${label} container is ${c.status}`,
        `Find out why the ${label} container is not running before starting it again.`,
      ],
    ];
  const findings: Finding[] = [];
  if (c.health === 'unhealthy')
    findings.push(['Failed', `${label} container is unhealthy`, `Review the ${label} container's status and logs.`]);
  if (c.health === 'starting')
    findings.push(['Warning', `${label} container is still starting`, 'Run the assessment again after startup.']);
  if (c.restartCount > 0 || c.oomKilled)
    findings.push([
      'Warning',
      `${label} container restarted ${c.restartCount} times${c.oomKilled ? ' and ran out of memory' : ''}`,
      `Review why the ${label} container restarted.`,
    ]);
  return findings;
}
const DANGEROUS_CAPABILITIES = new Set([
  'ALL',
  'SYS_ADMIN',
  'NET_ADMIN',
  'NET_RAW',
  'SYS_PTRACE',
  'SYS_MODULE',
  'SYS_RAWIO',
  'DAC_READ_SEARCH',
  'DAC_OVERRIDE',
  'BPF',
]);
const loopback = (ip: string): boolean => ip === '::1' || ip.startsWith('127.');

export function createPlatformChecks({ input, quarantineCount, queueStatus }: PlatformDependencies): AssuranceCheck[] {
  const fromSnapshot = (
    id: string,
    category: CheckCategory,
    evaluate: (snapshot: Snapshot, instance: HoneypotInstance) => CheckOutcome | Promise<CheckOutcome>,
  ): AssuranceCheck => ({
    id,
    category,
    run: async ({ instance }) => {
      const snapshot = await input.snapshot(instance.instanceId);
      if (!snapshot.ok) return notAssessed(`snapshot_${snapshot.reason}`, RERUN);
      const outcome = await evaluate(snapshot.value, instance);
      return { ...outcome, evidence: { ...outcome.evidence, snapshotCapturedAt: snapshot.value.capturedAt } };
    },
  });
  const fromHoneypot = (
    id: string,
    category: CheckCategory,
    evaluate: (honeypot: ContainerSnapshot, snapshot: Snapshot) => CheckOutcome,
  ): AssuranceCheck =>
    fromSnapshot(id, category, (snapshot) =>
      snapshot.containers.honeypot
        ? evaluate(snapshot.containers.honeypot, snapshot)
        : notAssessed('honeypot_container_missing', 'Deploy the honeypot, then run the assessment again.'),
    );
  const fromProbe = (
    id: string,
    category: CheckCategory,
    evaluate: (probe: ProbeResult, instance: HoneypotInstance) => CheckOutcome,
  ): AssuranceCheck => ({
    id,
    category,
    run: async ({ instance }) => {
      const probe = await input.probe(instance.instanceId);
      if (!probe.ok) return notAssessed(`probe_${probe.reason}`, RERUN);
      if (probe.value.host !== instance.connection.host) return notAssessed('probe_invalid', RERUN);
      const outcome = evaluate(probe.value, instance);
      return {
        ...outcome,
        evidence: {
          ...outcome.evidence,
          probeAddress: probe.value.probeAddress,
          probeStartedAt: probe.value.startedAt,
          probeEndedAt: probe.value.endedAt,
        },
      };
    },
  });

  return [
    fromSnapshot('health.honeypot-container', 'health', ({ containers: { honeypot } }) =>
      honeypot
        ? judge(runtime(honeypot), runtimeFindings('honeypot', honeypot))
        : judge({ container: null }, [
            ['Failed', 'honeypot container does not exist', 'Deploy the honeypot from its Compose definition.'],
          ]),
    ),

    fromProbe('health.expected-services', 'health', (probe, instance) => {
      const findings: Finding[] = [],
        services: string[] = [];
      let unassessed = false;
      for (const expected of instance.expectedServices) {
        const label = `${expected.name} ${expected.protocol}/${expected.port}`;
        const result =
          expected.protocol === 'tcp'
            ? probe.services.find((s) => s.port === expected.port && s.name === expected.name)
            : undefined;
        if (!result || result.outcome === 'error') {
          unassessed = true;
          services.push(`${label}: not assessed`);
          continue;
        }
        const banner = { ssh: /^SSH-2\.0-/, ftp: /^220[ -]/ }[expected.name];
        const method = banner ? `banner ${result.banner ?? 'none'}` : 'connection only';
        services.push(`${label}: ${result.outcome}${result.outcome === 'open' ? `, ${method}` : ''}`);
        if (result.outcome !== 'open')
          findings.push([
            'Failed',
            `${label} is unavailable (${result.outcome})`,
            'Check that the honeypot is running and its service is enabled.',
          ]);
        else if (banner && !banner.test(result.banner ?? ''))
          findings.push([
            'Failed',
            `${label} accepted a connection but did not identify itself as ${expected.name}`,
            'Check that the expected honeypot service is listening on this port.',
          ]);
      }
      if (unassessed && !findings.length)
        return { status: 'Not Assessed', evidence: { reason: 'service_not_probed', services }, recommendation: RERUN };
      return judge({ services }, findings);
    }),

    fromProbe('network.unexpected-services', 'network', (probe, instance) => {
      const required = UNEXPECTED_PORTS.filter(
        (port) => !instance.expectedServices.some((s) => s.protocol === 'tcp' && s.port === port),
      );
      const outcomes = new Map(probe.unexpectedPorts.map((p) => [p.port, p.outcome]));
      const open = required.filter((port) => outcomes.get(port) === 'open');
      const evidence = { portsChecked: required.map(String), openPorts: open.map(String) };
      if (open.length)
        return judge(
          evidence,
          open.map((port) => [
            'Failed',
            `unexpected service on tcp/${port}`,
            'Disable services that are not part of the honeypot, or register them if they are intended.',
          ]),
        );
      // Only a refused connection shows that a port is closed.
      const unclear = required.filter((port) => outcomes.get(port) !== 'closed');
      return unclear.length
        ? {
            status: 'Not Assessed',
            evidence: { ...evidence, reason: 'ports_not_confirmed_closed', unconfirmedPorts: unclear.map(String) },
            recommendation: RERUN,
          }
        : judge(evidence, []);
    }),

    fromHoneypot('network.published-ports', 'network', (honeypot) => {
      const ports = honeypot.publishedPorts.map(
        (p) => `${p.hostIp || '0.0.0.0'}:${p.hostPort || 'random'} -> ${p.containerPort}`,
      );
      const findings: Finding[] = honeypot.publishedPorts.map((p, i) =>
        loopback(p.hostIp)
          ? [
              'Warning',
              `port published on the host's loopback address: ${ports[i]}`,
              'Remove the published port unless local access is needed.',
            ]
          : [
              'Failed',
              `port published on a host network address: ${ports[i]}`,
              'Remove published honeypot ports from the Compose definition.',
            ],
      );
      if (honeypot.publishAllPorts)
        findings.push(['Failed', 'all exposed ports are published', 'Disable publishing of all ports.']);
      return judge({ publishedPorts: ports }, findings);
    }),

    fromHoneypot('network.isolation', 'network', (honeypot, { containers, networks }) => {
      const findings: Finding[] = [];
      const separate = 'Give the honeypot its own internal network.';
      if (honeypot.networkMode === 'host') findings.push(['Failed', 'honeypot uses the host network', separate]);
      if (honeypot.networkMode.startsWith('container:'))
        findings.push(['Failed', "honeypot shares another container's network", separate]);
      for (const [label, other] of [
        ['PostgreSQL', containers.postgres],
        ['RabbitMQ', containers.rabbitmq],
      ] as const) {
        const shared = honeypot.networks.filter((network) => other?.networks.includes(network));
        if (shared.length) findings.push(['Failed', `honeypot shares ${shared.join(', ')} with ${label}`, separate]);
      }
      const others = new Set<string>();
      let incomplete = false;
      for (const network of honeypot.networks) {
        const details = networks[network];
        if (!details) {
          incomplete ||= network !== 'none';
          continue;
        }
        if (!details.internal)
          findings.push([
            'Failed',
            `${network} is not internal, so the honeypot may reach other networks`,
            'Mark the honeypot network as internal.',
          ]);
        for (const member of details.members) if (member !== honeypot.name) others.add(member);
      }
      if (others.size)
        findings.push([
          'Warning',
          `other containers share a honeypot network: ${[...others].slice(0, 10).join(', ')}`,
          'Remove containers that do not need to reach the honeypot.',
        ]);
      if (!findings.length && incomplete) return notAssessed('network_details_missing', RERUN);
      // Without both containers the most important comparison is incomplete.
      if (!findings.length && (!containers.postgres || !containers.rabbitmq))
        return notAssessed(
          'infrastructure_container_missing',
          'Start PostgreSQL and RabbitMQ, then run the assessment again.',
        );
      return judge(
        {
          networks: honeypot.networks,
          networkMode: honeypot.networkMode,
          internal: honeypot.networks.every((n) => networks[n]?.internal ?? true),
        },
        findings,
      );
    }),

    fromHoneypot('configuration.privileges', 'configuration', (honeypot) => {
      const findings: Finding[] = [];
      if (honeypot.privileged) findings.push(['Failed', 'container is privileged', 'Disable privileged mode.']);
      for (const capability of honeypot.capAdd) {
        findings.push([
          DANGEROUS_CAPABILITIES.has(capability.toUpperCase().replace(/^CAP_/, '')) ? 'Failed' : 'Warning',
          `added capability ${capability}`,
          'Remove added capabilities that are not essential.',
        ]);
      }
      if (/^(0+|root)?(:|$)/.test(honeypot.user))
        findings.push(['Failed', 'container runs as root', 'Run the honeypot as an unprivileged user.']);
      if (honeypot.pidMode === 'host')
        findings.push(['Failed', 'container shares host processes', 'Remove the host process namespace.']);
      if (honeypot.deviceCount > 0) findings.push(['Failed', 'host devices are attached', 'Remove host devices.']);
      if (!honeypot.capDrop.some((c) => c.toUpperCase() === 'ALL'))
        findings.push(['Warning', 'default capabilities are kept', 'Drop all capabilities.']);
      if (!honeypot.noNewPrivileges)
        findings.push(['Warning', 'privilege escalation is not blocked', 'Set no-new-privileges.']);
      return judge(
        {
          user: honeypot.user || 'root (default)',
          privileged: honeypot.privileged,
          addedCapabilities: honeypot.capAdd,
          droppedCapabilities: honeypot.capDrop,
          noNewPrivileges: honeypot.noNewPrivileges,
          readOnlyRootFilesystem: honeypot.readOnlyRootFilesystem,
        },
        findings,
      );
    }),

    fromHoneypot('configuration.mounts', 'configuration', (honeypot) => {
      const findings: Finding[] = [];
      for (const { kind, source, destination, writable } of honeypot.mounts) {
        if (kind === 'docker-socket')
          findings.push([
            'Failed',
            `Docker socket mounted at ${destination}`,
            'Remove the Docker socket mount immediately; it gives control of the host.',
          ]);
        else if (kind === 'system')
          findings.push([
            'Failed',
            `sensitive host path mounted at ${destination}`,
            'Remove mounts of host system or home directories.',
          ]);
        else if (kind === 'repository' && /(^|\/)(secrets|\.git)(\/|$)|(^|\/)\.env/i.test(source ?? ''))
          findings.push([
            'Failed',
            `project secrets mounted at ${destination}`,
            'Never give a honeypot access to project secrets.',
          ]);
        else if (kind !== 'volume' && writable)
          findings.push([
            'Failed',
            `writable host mount at ${destination}`,
            'Make host mounts read-only or use a named volume.',
          ]);
        else if (kind === 'host' || kind === 'other')
          findings.push([
            'Warning',
            `mount from outside the project at ${destination}`,
            'Confirm that this mount is needed.',
          ]);
      }
      return judge(
        {
          mounts: honeypot.mounts
            .slice(0, 50)
            .map(
              (m) =>
                `${m.kind} ${m.source ?? '(path withheld)'} -> ${m.destination} (${m.writable ? 'writable' : 'read-only'})`,
            ),
        },
        findings,
      );
    }),

    fromHoneypot('configuration.resource-limits', 'configuration', (honeypot) => {
      const limits = [
        ['memory', honeypot.memoryBytes],
        ['CPU', honeypot.nanoCpus],
        ['process', honeypot.pidsLimit],
      ] as const;
      return judge(
        { memoryBytes: honeypot.memoryBytes, cpus: honeypot.nanoCpus / 1e9, pidsLimit: honeypot.pidsLimit },
        limits
          .filter(([, value]) => value <= 0)
          .map(([name]) => ['Warning', `no ${name} limit`, 'Set memory, CPU and process limits.']),
      );
    }),

    fromSnapshot('configuration.source-identity', 'configuration', ({ sources }, instance) => {
      if (!sources)
        return notAssessed(
          'source_registry_unavailable',
          'Check that the ingestion backend is running, then run the assessment again.',
        );
      const source = sources.find((s) => s.id === instance.sourceId);
      return judge(
        { sourceId: instance.sourceId, configuredType: source?.type ?? null },
        !source
          ? [
              [
                'Failed',
                'source identity is not configured in the ingestion backend',
                "Start the backend with the source registry that includes this honeypot's collector.",
              ],
            ]
          : source.type !== instance.honeypotType
            ? [
                [
                  'Failed',
                  `source identity is configured as ${source.type}`,
                  'Correct the honeypot type in the source registry.',
                ],
              ]
            : [],
      );
    }),

    fromSnapshot('pipeline.collector', 'pipeline', ({ containers: { collector, honeypot, backend } }) => {
      if (!collector)
        return judge({ container: null }, [
          ['Failed', 'collector container does not exist', "Deploy this honeypot's collector."],
        ]);
      const findings = runtimeFindings('collector', collector);
      const volumes = new Set(honeypot?.mounts.filter((m) => m.kind === 'volume').map((m) => m.source));
      const logs = collector.mounts.filter((m) => m.kind === 'volume' && volumes.has(m.source));
      if (honeypot && !logs.length)
        findings.push([
          'Failed',
          'collector does not mount any honeypot volume',
          "Mount the honeypot's log volume read-only in its collector.",
        ]);
      if (logs.some((m) => m.writable))
        findings.push(['Warning', 'collector can modify honeypot logs', 'Mount the honeypot log volume read-only.']);
      if (backend && !backend.networks.some((network) => collector.networks.includes(network)))
        findings.push([
          'Failed',
          'collector shares no network with the ingestion backend',
          'Attach the collector to the ingestion network.',
        ]);
      return judge(
        {
          ...runtime(collector),
          logVolumes: logs.map((m) => m.source ?? ''),
          note: 'A running collector does not prove that events are collected.',
        },
        findings,
      );
    }),

    {
      id: 'pipeline.rabbitmq',
      category: 'pipeline',
      run: async () => {
        if (!queueStatus)
          return notAssessed('broker_not_configured', 'Run the assessment with the documented command.');
        let queue: { messages: number; consumers: number };
        try {
          queue = await queueStatus();
        } catch (error) {
          const code = (error as { code?: unknown }).code;
          return ['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ETIMEDOUT', 'ECONNRESET'].includes(
            String(code),
          )
            ? judge({ connection: String(code) }, [
                ['Failed', 'RabbitMQ is unreachable', 'Check the RabbitMQ container and its network.'],
              ])
            : notAssessed('queue_status_unavailable', 'Check the consumer credentials, permissions and event queue.');
        }
        return judge(
          { connection: 'ready', queuedMessages: queue.messages, consumers: queue.consumers },
          queue.consumers
            ? []
            : [
                [
                  queue.messages ? 'Failed' : 'Warning',
                  'no worker is consuming the event queue',
                  'Check that the worker is running and ready.',
                ],
              ],
        );
      },
    },

    {
      id: 'pipeline.postgresql',
      category: 'pipeline',
      run: async () => {
        // The assessment itself is stored here, so a total outage stops the command before any result.
        try {
          await quarantineCount();
        } catch {
          return judge({ connection: 'unavailable' }, [
            [
              'Failed',
              'PostgreSQL cannot be queried',
              'Check the PostgreSQL container, migrations and application role.',
            ],
          ]);
        }
        return judge({ connection: 'ready', role: 'hia_app' }, []);
      },
    },

    fromSnapshot('pipeline.worker', 'pipeline', async ({ containers: { worker }, workerStatus }) => {
      if (!worker)
        return judge({ container: null }, [['Failed', 'worker container does not exist', 'Deploy the worker.']]);
      const findings = runtimeFindings('worker', worker);
      const quarantined = await quarantineCount().catch(() => null);
      const evidence: Evidence = {
        ...runtime(worker),
        worker: workerStatus?.worker ?? null,
        database: workerStatus?.database ?? null,
        analysis: workerStatus?.analysis ?? null,
        quarantinedMessages: quarantined,
      };
      if (workerStatus) {
        if (workerStatus.worker !== 'ready')
          findings.push([
            'Failed',
            `event processing is not running (${workerStatus.worker})`,
            'Review the worker log and its database and broker connections.',
          ]);
        if (workerStatus.database !== 'ready')
          findings.push(['Failed', 'worker cannot use the database', 'Check PostgreSQL and its migrations.']);
        if (workerStatus.analysis !== 'ready')
          findings.push(['Warning', `automatic analysis is ${workerStatus.analysis}`, 'Review the worker log.']);
      }
      if (quarantined)
        findings.push(['Warning', `${quarantined} quarantined messages`, 'Review the quarantined messages.']);
      if (!findings.length && (!workerStatus || quarantined === null)) {
        return {
          status: 'Not Assessed',
          evidence: { ...evidence, reason: 'worker_status_unavailable' },
          recommendation: RERUN,
        };
      }
      return judge(evidence, findings);
    }),
  ];
}
