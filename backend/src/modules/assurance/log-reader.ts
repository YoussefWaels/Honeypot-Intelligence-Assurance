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
const RECORD_WAIT_MS = 15_000,
  FORWARD_WAIT_MS = 10_000,
  SETTLE_MS = 3000,
  POLL_MS = 250;

const sha256 = z.string().regex(/^[0-9a-f]{64}$/);
export const logEvidenceSchema = z.strictObject({
  status: z.enum(['read', 'missing', 'unreadable']),
  readAt: z.iso.datetime(),
  periodFrom: z.iso.datetime(),
  /** Later than periodFrom when the earlier part of the period cannot be compared. */
  coveredFrom: z.iso.datetime(),
  uncoveredReason: z.enum(['rotated_log_unavailable', 'size_limit']).nullable(),
  rotatedFilesRead: z.number().int().min(0),
  /** Complete lines that are not dated JSON events, so they cannot be placed in the period. */
  unreadableLines: z.number().int().min(0),
  bufferStatus: z.enum(['read', 'unreadable']),
  entries: z.array(z.strictObject({ sha256, time: z.iso.datetime(), buffered: z.boolean() })).max(MAX_ENTRIES),
  /** The first line carrying the marker, and how many do. */
  marked: z
    .strictObject({ count: z.number().int().min(1), sha256, time: z.iso.datetime(), buffered: z.boolean() })
    .nullable(),
});
export type LogEvidence = z.infer<typeof logEvidenceSchema>;
const requestSchema = z.strictObject({
  honeypotType: z.enum(['cowrie', 'opencanary']),
  from: z.iso.datetime({ precision: 3 }),
  marker: z.string().min(16).max(64).nullable(),
});
export type LogRequest = z.infer<typeof requestSchema>;

const hash = (data: Buffer): string => createHash('sha256').update(data).digest('hex');
/** The time the honeypot wrote in the event, in UTC. */
export function eventTime(type: LogRequest['honeypotType'], event: unknown): string | null {
  const fields = event && typeof event === 'object' ? (event as Record<string, unknown>) : {};
  const text =
    type === 'cowrie'
      ? fields.timestamp
      : typeof fields.utc_time === 'string'
        ? `${fields.utc_time.replace(' ', 'T')}Z`
        : null;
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
    if (width) {
      if (start + width <= chunk.length) length = chunk.readUIntBE(start, width);
      start += width;
    } else if (type >= 0xa0 && type <= 0xbf) length = type & 0x1f;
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
      const chunk = await readFile(join(entry.parentPath, entry.name)).catch((error: NodeJS.ErrnoException) => {
        if (error.code === 'ENOENT') return Buffer.alloc(0);
        throw error;
      });
      for (const value of bufferedHashes(chunk)) hashes.add(value);
    }
    return hashes;
  } catch {
    return null;
  }
}

interface LogFile {
  name: string;
  inode: number;
  modified: number;
}
/** The current log and its rotated files, newest first. */
async function listLogs(directory: string, file: string): Promise<LogFile[]> {
  const found: LogFile[] = [];
  for (const name of await readdir(directory)) {
    if (name !== file && !name.startsWith(`${file}.`)) continue;
    const { ino, mtimeMs } = await stat(join(directory, name));
    found.push({ name, inode: ino, modified: mtimeMs });
  }
  // Numbered files are newest at 1; dated files sort by date.
  const number = ({ name }: LogFile): number =>
    name === file ? 0 : /^\d+$/.test(name.slice(file.length + 1)) ? Number(name.slice(file.length + 1)) : NaN;
  return found.sort((a, b) =>
    a.name === file ? -1 : b.name === file ? 1 : number(a) - number(b) || (a.name < b.name ? 1 : -1),
  );
}
async function readTail(path: string, maximum: number): Promise<{ content: Buffer; skipped: boolean }> {
  const handle = await open(path, 'r');
  try {
    const details = await handle.stat();
    if (!details.isFile()) throw new Error('Not a file');
    const { size } = details;
    const start = Math.max(0, size - maximum);
    const content = Buffer.alloc(size - start);
    return {
      content: content.subarray(0, (await handle.read(content, 0, content.length, start)).bytesRead),
      skipped: start > 0,
    };
  } finally {
    await handle.close();
  }
}

/** OpenCanary keeps this many rotated files (backupCount in opencanary.conf) and deletes older ones. */
const OPENCANARY_ROTATED_FILES = 3;
type LogLimits = { bytes: number; entries: number };
async function readOnce(
  logs: string,
  { honeypotType, from, marker }: LogRequest,
  limits: LogLimits,
): Promise<{ evidence: LogEvidence; stable: boolean }> {
  const file = `${honeypotType}.json`,
    readAt = new Date().toISOString();
  const evidence: LogEvidence = {
    status: 'read',
    readAt,
    periodFrom: from,
    coveredFrom: from,
    uncoveredReason: null,
    rotatedFilesRead: 0,
    unreadableLines: 0,
    bufferStatus: 'read',
    entries: [],
    marked: null,
  };
  const limitCoverage = (time: string, reason: NonNullable<LogEvidence['uncoveredReason']>): void => {
    if (time > evidence.coveredFrom) {
      evidence.coveredFrom = time;
      evidence.uncoveredReason = reason;
    }
  };
  let files: LogFile[];
  try {
    files = await listLogs(logs, file);
  } catch {
    return { evidence: { ...evidence, status: 'unreadable' }, stable: true };
  }
  if (files[0]?.name !== file) return { evidence: { ...evidence, status: 'missing' }, stable: true };

  const start = Date.parse(from);
  let remaining = limits.bytes,
    earliest: string | null = null,
    entries: LogEvidence['entries'] = [],
    numbered = 0;
  for (const [index, { name, modified }] of files.entries()) {
    // A rotated file last written before the period holds nothing from it, and shows that nothing between was deleted.
    if (index && modified < start) break;
    let part: Awaited<ReturnType<typeof readTail>> | undefined;
    const continuous = honeypotType !== 'opencanary' || !index || name === `${file}.${index}`;
    if (continuous)
      try {
        part = await readTail(join(logs, name), remaining);
      } catch {
        /* Handled below. */
      }
    if (!part) {
      if (!index) return { evidence: { ...evidence, status: 'unreadable' }, stable: true };
      // Nothing older is compared, because it would not be connected to the newer part.
      limitCoverage(earliest ?? readAt, 'rotated_log_unavailable');
      break;
    }
    const { content, skipped } = part;
    remaining -= content.length;
    if (index) {
      evidence.rotatedFilesRead++;
      numbered = index;
    }
    // Text after the current log's last newline is still being written; text before the first is incomplete when the start was skipped.
    let position = skipped ? content.indexOf(10) + 1 : 0,
      first: string | null = null;
    const found: LogEvidence['entries'] = [];
    for (let end = content.indexOf(10, position); end >= 0; position = end + 1, end = content.indexOf(10, position)) {
      const line = content.subarray(position, end);
      if (!line.length) continue;
      let time: string | null = null;
      try {
        time = eventTime(honeypotType, JSON.parse(line.toString('utf8')));
      } catch {
        /* Counted below. */
      }
      if (!time) {
        evidence.unreadableLines++;
        continue;
      }
      first ??= time;
      const entry = { sha256: hash(line), time, buffered: false };
      if (time >= from) found.push(entry);
      if (marker && line.includes(marker))
        evidence.marked = evidence.marked
          ? { ...evidence.marked, count: evidence.marked.count + 1 }
          : { count: 1, ...entry };
    }
    entries = [...found, ...entries];
    earliest = first ?? earliest;
    if (skipped) {
      limitCoverage(earliest ?? readAt, 'size_limit');
      break;
    }
    if (honeypotType === 'opencanary' && numbered >= OPENCANARY_ROTATED_FILES)
      limitCoverage(earliest ?? readAt, 'rotated_log_unavailable');
  }
  if (entries.length > limits.entries) {
    entries = entries.slice(-limits.entries);
    limitCoverage(entries[0]!.time, 'size_limit');
  }
  evidence.entries = entries;
  // A rotation while reading could skip or repeat a file.
  const names = (list: LogFile[]): string => JSON.stringify(list.map((f) => [f.name, f.inode]));
  return {
    evidence,
    stable: await listLogs(logs, file).then(
      (after) => names(after) === names(files),
      () => false,
    ),
  };
}

export async function readLog(
  logs: string,
  buffer: string,
  request: LogRequest,
  limits: LogLimits = { bytes: MAX_LOG_BYTES, entries: MAX_ENTRIES },
): Promise<LogEvidence> {
  for (let attempt = 0; ; attempt++) {
    const { evidence, stable } = await readOnce(logs, request, limits);
    if (stable) {
      // Read after the log, so an event that is logged in between cannot look as if it had already left the buffer.
      const buffered = await readBuffer(buffer);
      if (!buffered) return { ...evidence, bufferStatus: 'unreadable' };
      for (const entry of [...evidence.entries, ...(evidence.marked ? [evidence.marked] : [])])
        entry.buffered = buffered.has(entry.sha256);
      return evidence;
    }
    if (attempt === 2) return { ...evidence, status: 'unreadable', entries: [], marked: null };
  }
}

/** Waits a bounded time for the marked event to be logged and to leave the collector's buffer. */
export async function observeLog(
  logs: string,
  buffer: string,
  request: LogRequest,
  waits = { recordMs: RECORD_WAIT_MS, forwardMs: FORWARD_WAIT_MS, settleMs: SETTLE_MS, pollMs: POLL_MS },
): Promise<LogEvidence> {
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
  console.log(
    JSON.stringify(
      await observeLog(
        '/logs',
        '/state/buffer',
        requestSchema.parse(JSON.parse(Buffer.concat(chunks).toString('utf8'))),
      ),
    ),
  );
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => {
    console.error('Honeypot log comparison data unavailable.');
    process.exitCode = 1;
  });
}
