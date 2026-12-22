import { createHash } from 'node:crypto';
import { open, readdir, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { z } from 'zod';

/**
 * Runs in a short-lived container with no network and read-only mounts of one honeypot's log volume and its collector's
 * state volume. Only hashes, times and counts leave it; log content is never printed.
 */
const MAX_LOG_BYTES = 16 * 1024 * 1024;
export const MAX_ENTRIES = 10_000;
const RECORD_WAIT_MS = 15_000, FORWARD_WAIT_MS = 10_000, SETTLE_MS = 3000, POLL_MS = 250;

const sha256 = z.string().regex(/^[0-9a-f]{64}$/);
export const logEvidenceSchema = z.strictObject({
  status: z.enum(['read', 'missing', 'unreadable']),
  readAt: z.iso.datetime(), periodFrom: z.iso.datetime(),
  /** Later than periodFrom when the earlier part of the period cannot be compared. */
  coveredFrom: z.iso.datetime(),
  uncoveredReason: z.enum(['rotated', 'size_limit']).nullable(),
  /** Complete lines that are not dated JSON events, so they cannot be placed in the period. */
  unreadableLines: z.number().int().min(0),
  bufferStatus: z.enum(['read', 'unreadable']),
  entries: z.array(z.strictObject({ sha256, time: z.iso.datetime(), buffered: z.boolean() })).max(MAX_ENTRIES),
  /** The first line carrying the marker, and how many do. */
  marked: z.strictObject({ count: z.number().int().min(1), sha256, time: z.iso.datetime(), buffered: z.boolean() }).nullable(),
});
export type LogEvidence = z.infer<typeof logEvidenceSchema>;
const requestSchema = z.strictObject({ honeypotType: z.enum(['cowrie', 'opencanary']), from: z.iso.datetime({ precision: 3 }), marker: z.string().min(16).max(64).nullable() });
export type LogRequest = z.infer<typeof requestSchema>;

const hash = (data: Buffer): string => createHash('sha256').update(data).digest('hex');
/** The time the honeypot wrote in the event, in UTC. */
export function eventTime(type: LogRequest['honeypotType'], event: unknown): string | null {
  const fields = event && typeof event === 'object' ? event as Record<string, unknown> : {};
  const text = type === 'cowrie' ? fields.timestamp : typeof fields.utc_time === 'string' ? `${fields.utc_time.replace(' ', 'T')}Z` : null;
  return z.iso.datetime({ offset: true }).safeParse(text).success ? new Date(text as string).toISOString() : null;
}

/** Hashes of raw_event strings in the collector's undelivered chunks, which store them unescaped as MessagePack. */
export function bufferedHashes(chunk: Buffer): Set<string> {
  const key = Buffer.concat([Buffer.from([0xa9]), Buffer.from('raw_event')]);
  const hashes = new Set<string>();
  for (let at = chunk.indexOf(key); at >= 0;) {
    let start = at + key.length;
    const type = chunk[start++] ?? 0;
    let length = -1;
    const width = type === 0xd9 ? 1 : type === 0xda ? 2 : type === 0xdb ? 4 : 0;
    if (width) { if (start + width <= chunk.length) length = chunk.readUIntBE(start, width); start += width; }
    else if (type >= 0xa0 && type <= 0xbf) length = type & 0x1f;
    const valid = length >= 0 && start + length <= chunk.length;
    if (valid) hashes.add(hash(chunk.subarray(start, start + length)));
    at = chunk.indexOf(key, valid ? start + length : at + 1);
  }
  return hashes;
}
async function readBuffer(directory: string): Promise<Set<string> | null> {
  const hashes = new Set<string>();
  try {
    for (const entry of await readdir(directory, { recursive: true, withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith('.flb')) continue;
      // A chunk that disappears while being read was delivered or dropped.
      const chunk = await readFile(join(entry.parentPath, entry.name)).catch((error: NodeJS.ErrnoException) => { if (error.code === 'ENOENT') return Buffer.alloc(0); throw error; });
      for (const value of bufferedHashes(chunk)) hashes.add(value);
    }
    return hashes;
  } catch { return null; }
}

export async function readLog(logs: string, buffer: string, { honeypotType, from, marker }: LogRequest, limits = { bytes: MAX_LOG_BYTES, entries: MAX_ENTRIES }): Promise<LogEvidence> {
  const file = `${honeypotType}.json`;
  const evidence: LogEvidence = { status: 'read', readAt: new Date().toISOString(), periodFrom: from, coveredFrom: from, uncoveredReason: null,
    unreadableLines: 0, bufferStatus: 'read', entries: [], marked: null };
  let content: Buffer, skipped: boolean, rotated = false;
  try {
    const handle = await open(join(logs, file), 'r');
    try {
      const { size } = await handle.stat();
      const start = Math.max(0, size - limits.bytes);
      content = Buffer.alloc(size - start);
      content = content.subarray(0, (await handle.read(content, 0, content.length, start)).bytesRead);
      skipped = start > 0;
    } finally { await handle.close(); }
    evidence.readAt = new Date().toISOString();
    // Listed after reading, so a rotation in between is noticed.
    for (const name of await readdir(logs)) {
      if (name.startsWith(`${file}.`) && (await stat(join(logs, name))).mtimeMs >= Date.parse(from)) rotated = true;
    }
  } catch (error) {
    return { ...evidence, status: (error as NodeJS.ErrnoException).code === 'ENOENT' ? 'missing' : 'unreadable' };
  }
  const buffered = await readBuffer(buffer);
  if (!buffered) evidence.bufferStatus = 'unreadable';
  // Text after the last newline is still being written; text before the first is incomplete when the start was skipped.
  let position = skipped ? content.indexOf(10) + 1 : 0;
  let firstTime: string | null = null;
  for (let end = content.indexOf(10, position); end >= 0; position = end + 1, end = content.indexOf(10, position)) {
    const line = content.subarray(position, end);
    if (!line.length) continue;
    let time: string | null = null;
    try { time = eventTime(honeypotType, JSON.parse(line.toString('utf8'))); } catch { /* Counted below. */ }
    if (!time) { evidence.unreadableLines++; continue; }
    firstTime ??= time;
    const digest = hash(line);
    const entry = { sha256: digest, time, buffered: buffered?.has(digest) ?? false };
    if (time >= from) evidence.entries.push(entry);
    if (marker && line.includes(marker)) evidence.marked = evidence.marked ? { ...evidence.marked, count: evidence.marked.count + 1 } : { count: 1, ...entry };
  }
  const limitCoverage = (time: string, reason: 'rotated' | 'size_limit'): void => {
    if (time > evidence.coveredFrom) { evidence.coveredFrom = time; evidence.uncoveredReason = reason; }
  };
  if (skipped) limitCoverage(firstTime ?? evidence.readAt, 'size_limit');
  if (rotated) limitCoverage(firstTime ?? evidence.readAt, 'rotated');
  if (evidence.entries.length > limits.entries) {
    evidence.entries = evidence.entries.slice(-limits.entries);
    limitCoverage(evidence.entries[0]!.time, 'size_limit');
  }
  return evidence;
}

/** Waits a bounded time for the marked event to be logged and to leave the collector's buffer. */
export async function observeLog(logs: string, buffer: string, request: LogRequest,
  waits = { recordMs: RECORD_WAIT_MS, forwardMs: FORWARD_WAIT_MS, settleMs: SETTLE_MS, pollMs: POLL_MS }): Promise<LogEvidence> {
  const started = performance.now();
  let evidence = await readLog(logs, buffer, request);
  while (request.marker && !evidence.marked && performance.now() - started < waits.recordMs) {
    await sleep(waits.pollMs);
    evidence = await readLog(logs, buffer, request);
  }
  if (!evidence.marked) return evidence;
  // An event the collector has not read yet is not in its buffer either, so allow time for that first.
  await sleep(waits.settleMs);
  const recorded = performance.now();
  do {
    evidence = await readLog(logs, buffer, request);
    if (!evidence.marked?.buffered) break;
    await sleep(waits.pollMs);
  } while (performance.now() - recorded < waits.forwardMs);
  return evidence;
}

async function main(): Promise<void> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  console.log(JSON.stringify(await observeLog('/logs', '/state/buffer', requestSchema.parse(JSON.parse(Buffer.concat(chunks).toString('utf8'))))));
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => { console.error('Honeypot log comparison data unavailable.'); process.exitCode = 1; });
}
