import { createConnection } from 'node:net';
import { networkInterfaces } from 'node:os';
import { pathToFileURL } from 'node:url';
import { z } from 'zod';
import { instanceSchema } from './model.js';

/** Ports that should be closed on a honeypot unless its registration expects them. */
export const UNEXPECTED_PORTS = [
  21, 22, 23, 80, 443, 445, 2121, 2222, 2223, 2375, 3306, 3389, 5432, 5672, 6379, 8080,
] as const;
const CONNECT_TIMEOUT_MS = 2000,
  BANNER_TIMEOUT_MS = 3000,
  MAX_BANNER = 100;

export const OUTCOMES = ['open', 'closed', 'no_response', 'unresolved', 'error'] as const;
const portResult = z.strictObject({ port: z.number().int().min(1).max(65535), outcome: z.enum(OUTCOMES) });
export const probeSchema = z.strictObject({
  version: z.literal(1),
  instanceId: z.string().max(64),
  host: z.string().max(253),
  probeAddress: z.string().max(45),
  startedAt: z.iso.datetime(),
  endedAt: z.iso.datetime(),
  services: z
    .array(portResult.extend({ name: z.string().max(32), banner: z.string().max(MAX_BANNER).nullable() }))
    .max(20),
  unexpectedPorts: z.array(portResult).max(UNEXPECTED_PORTS.length),
});
export type ProbeResult = z.infer<typeof probeSchema>;
type Outcome = (typeof OUTCOMES)[number];

/** Connects, optionally reads what the server sends first, and closes. It never sends data. */
export function probePort(
  host: string,
  port: number,
  readBanner: boolean,
  connectMs = CONNECT_TIMEOUT_MS,
  bannerMs = BANNER_TIMEOUT_MS,
): Promise<{ outcome: Outcome; banner: string | null }> {
  return new Promise((resolve) => {
    let connected = false,
      received = '';
    const socket = createConnection({ host, port });
    const finish = (outcome: Outcome): void => {
      clearTimeout(timer);
      socket.destroy();
      // The response is attacker-controllable: keep one short line of printable ASCII.
      const line = received
        .split(/[\r\n]/)[0]!
        .replace(/[^\x20-\x7e]/g, '?')
        .slice(0, MAX_BANNER);
      resolve({ outcome, banner: line || null });
    };
    let timer = setTimeout(() => finish('no_response'), connectMs);
    socket.on('connect', () => {
      connected = true;
      if (!readBanner) {
        finish('open');
        return;
      }
      clearTimeout(timer);
      timer = setTimeout(() => finish('open'), bannerMs);
    });
    socket.on('data', (data: Buffer) => {
      received += data.toString('latin1');
      if (/[\r\n]/.test(received) || received.length >= MAX_BANNER) finish('open');
    });
    socket.on('error', (error: NodeJS.ErrnoException) =>
      finish(
        connected
          ? 'open'
          : error.code === 'ECONNREFUSED'
            ? 'closed'
            : error.code === 'ENOTFOUND' || error.code === 'EAI_AGAIN'
              ? 'unresolved'
              : error.code === 'EHOSTUNREACH' || error.code === 'ETIMEDOUT'
                ? 'no_response'
                : 'error',
      ),
    );
    socket.on('close', () => {
      if (connected) finish('open');
    });
  });
}

function localAddress(): string {
  return (
    Object.values(networkInterfaces())
      .flat()
      .find((address) => address && !address.internal && address.family === 'IPv4')?.address ?? ''
  );
}

export async function probeInstance(input: unknown): Promise<ProbeResult> {
  const {
    instanceId,
    connection: { host },
    expectedServices,
  } = instanceSchema.parse(input);
  const probeAddress = localAddress();
  const startedAt = new Date().toISOString();
  const services: ProbeResult['services'] = [],
    unexpectedPorts: ProbeResult['unexpectedPorts'] = [];
  for (const service of expectedServices.filter((s) => s.protocol === 'tcp')) {
    // HTTP servers send nothing until a request arrives, so only the connection is checked.
    services.push({
      name: service.name,
      port: service.port,
      ...(await probePort(host, service.port, service.name !== 'http')),
    });
  }
  for (const port of UNEXPECTED_PORTS) {
    if (expectedServices.some((s) => s.protocol === 'tcp' && s.port === port)) continue;
    unexpectedPorts.push({ port, outcome: (await probePort(host, port, false)).outcome });
  }
  return {
    version: 1,
    instanceId,
    host,
    probeAddress,
    startedAt,
    endedAt: new Date().toISOString(),
    services,
    unexpectedPorts,
  };
}

/** Announces its address, then waits: the caller sends the instance only after labelling that address as test activity. */
async function main(): Promise<void> {
  console.log(JSON.stringify({ probeAddress: localAddress() }));
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  console.log(JSON.stringify(await probeInstance(JSON.parse(Buffer.concat(chunks).toString('utf8')))));
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => {
    console.error('Service probe failed.');
    process.exitCode = 1;
  });
}
