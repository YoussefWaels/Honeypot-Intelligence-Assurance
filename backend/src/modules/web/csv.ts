import { once } from 'node:events';
import type { Writable } from 'node:stream';
import type { ExportedEvent } from '../intelligence/events.js';

export const CSV_COLUMNS = ['time_utc', 'instance_id', 'service', 'event_type', 'source_ip', 'source_port', 'session_id', 'username', 'password', 'command_or_path', 'test_activity'] as const;
/** The same characters that the pages write out. See frontend/src/components/captured.tsx. */
const HIDDEN = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]|[\u{e0000}-\u{e007f}]/gu;
/** What a spreadsheet could run as a formula, also after leading spaces. */
const FORMULA = /^\s*[=+\-@]|^ *[\t\r\n]/;
/** Where Excel can start a new cell inside a quoted field: in many regions it splits at semicolons, and then no longer respects these quotes. */
const INNER_CELL = /[;\t\n][\s";]*[=+\-@]?/g;

/** One quoted field of untrusted text. It cannot leave its cell or start a formula. */
export function csvText(value: string | null): string {
  if (value === null) return '""';
  const risky = FORMULA.test(value), text = value.replace(HIDDEN, (character) => `\\u{${character.codePointAt(0)!.toString(16)}}`);
  const safe = text.replace(INNER_CELL, (found) => /[=+\-@]$/.test(found) ? `${found.slice(0, -1)}'${found.slice(-1)}` : found);
  return `"${risky ? "'" : ''}${safe.replaceAll('"', '""')}"`;
}
export const csvRow = (event: ExportedEvent): string => [csvText(event.time), csvText(event.instanceId), csvText(event.service), csvText(event.eventType), csvText(event.sourceIp), event.sourcePort ?? '',
  csvText(event.sessionId), csvText(event.username), csvText(event.password), csvText(event.commandOrPath), event.testActivity ? 'true' : 'false'].join(',') + '\r\n';

/** Writes batch by batch and waits for a slow reader, so the file is never held in memory. Stops if the reader leaves. */
export async function writeCsv(out: Writable, batches: AsyncIterable<ExportedEvent[]>): Promise<void> {
  // The mark tells Excel that this is UTF-8.
  let text = `\ufeff${CSV_COLUMNS.join(',')}\r\n`;
  for await (const batch of batches) {
    text += batch.map(csvRow).join('');
    if (out.destroyed) return;
    if (!out.write(text)) {
      const waiting = new AbortController(), { signal } = waiting;
      try { await Promise.race([once(out, 'drain', { signal }), once(out, 'close', { signal })].map((event) => event.catch((error: unknown) => { if (!signal.aborted) throw error; }))); } finally { waiting.abort(); }
    }
    text = '';
  }
  if (!out.destroyed) out.end(text);
}
export const exportName = (now: number): string => `hia-events-${new Date(now).toISOString().slice(0, 19).replaceAll(/[-:]/g, '')}Z.csv`;
