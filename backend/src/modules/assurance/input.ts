import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { z } from 'zod';
import { probeSchema, type ProbeResult } from './probe.js';

export const MAX_INPUT_AGE_MS = 5 * 60_000;
const MAX_CLOCK_SKEW_MS = 60_000;
const MAX_INPUT_BYTES = 256 * 1024;

const text = z.string().max(300);
const container = z.strictObject({
  name: text, status: text, health: text.nullable(), restartCount: z.number().int(), oomKilled: z.boolean(), startedAt: text,
  user: text, privileged: z.boolean(), capAdd: z.array(text), capDrop: z.array(text), noNewPrivileges: z.boolean(), readOnlyRootFilesystem: z.boolean(),
  networkMode: text, pidMode: text, publishAllPorts: z.boolean(), deviceCount: z.number().int(),
  publishedPorts: z.array(z.strictObject({ containerPort: text, hostIp: text, hostPort: text })),
  networks: z.array(text),
  mounts: z.array(z.strictObject({ type: text, destination: text, writable: z.boolean(),
    /** Host paths outside the repository are classified by the collector and never included. */
    kind: z.enum(['volume', 'repository', 'docker-socket', 'system', 'host', 'other']), source: text.nullable() })),
  memoryBytes: z.number(), nanoCpus: z.number(), pidsLimit: z.number(),
});
export type ContainerSnapshot = z.infer<typeof container>;
/** Strict: a field outside the allowlist makes the whole snapshot invalid. */
export const snapshotSchema = z.strictObject({
  version: z.literal(1), capturedAt: z.iso.datetime(), instanceId: text,
  containers: z.strictObject({ honeypot: container.nullable(), collector: container.nullable(), backend: container.nullable(),
    worker: container.nullable(), postgres: container.nullable(), rabbitmq: container.nullable() }),
  networks: z.record(text, z.strictObject({ internal: z.boolean(), members: z.array(text) })),
  workerStatus: z.strictObject({ worker: text, database: text, analysis: text }).nullable(),
  sources: z.array(z.strictObject({ id: text, type: text })).nullable(),
});
export type Snapshot = z.infer<typeof snapshotSchema>;

export type Input<T> = { ok: true; value: T } | { ok: false; reason: 'missing' | 'invalid' | 'stale' };
export interface AssessmentInput { snapshot(instanceId: string): Promise<Input<Snapshot>>; probe(instanceId: string): Promise<Input<ProbeResult>> }

/** Reads files written by the host-side collector. Freshness is judged when each check runs. */
export function fileInput(directory: string, now: () => number = Date.now): AssessmentInput {
  const load = async <T extends { instanceId: string }>(file: string, schema: z.ZodType<T>, capturedAt: (value: T) => string, instanceId: string): Promise<Input<T>> => {
    let content: Buffer;
    try { content = await readFile(join(directory, file)); } catch { return { ok: false, reason: 'missing' }; }
    let value: T;
    try {
      if (content.length > MAX_INPUT_BYTES) return { ok: false, reason: 'invalid' };
      value = schema.parse(JSON.parse(content.toString('utf8')));
    } catch { return { ok: false, reason: 'invalid' }; }
    if (value.instanceId !== instanceId) return { ok: false, reason: 'invalid' };
    const age = now() - Date.parse(capturedAt(value));
    return age > MAX_INPUT_AGE_MS || age < -MAX_CLOCK_SKEW_MS ? { ok: false, reason: 'stale' } : { ok: true, value };
  };
  return {
    snapshot: (instanceId) => load('snapshot.json', snapshotSchema, (value) => value.capturedAt, instanceId),
    probe: (instanceId) => load('probe.json', probeSchema, (value) => value.endedAt, instanceId),
  };
}
