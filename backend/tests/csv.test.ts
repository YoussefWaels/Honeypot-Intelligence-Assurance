import { PassThrough } from 'node:stream';
import { describe, expect, it } from 'vitest';
import type { ExportedEvent } from '../src/modules/intelligence/events.js';
import { csvText, writeCsv } from '../src/modules/web/csv.js';

const event: ExportedEvent = {
  eventId: 'x',
  time: 't',
  instanceId: 'i',
  service: null,
  eventType: 'e',
  sourceIp: null,
  sourcePort: null,
  sessionId: null,
  testActivity: true,
  username: null,
  password: null,
  commandOrPath: 'x'.repeat(1000),
};

describe('CSV text', () => {
  it.each([
    ['root', '"root"'],
    [null, '""'],
    ['', '""'],
    ['=1+1', `"'=1+1"`],
    ['+1', `"'+1"`],
    ['-1', `"'-1"`],
    ['@SUM(A1)', `"'@SUM(A1)"`],
    ['  =1', `"'  =1"`],
    ['\t=1', `"'\t'=1"`],
    ['\tx', `"'\tx"`],
    ['\n=1', `"'\n'=1"`],
    ['\r=1', `"'\\u{d}=1"`],
    ['a=1', '"a=1"'],
    ['"=1', '"""=1"'],
    ['a","=1', '"a"",""=1"'],
    ['a\nb', '"a\nb"'],
    // Excel splits at semicolons in many regions, which ends the quoted cell early.
    ['x;=1', `"x;'=1"`],
    ['x; "=1', `"x; ""'=1"`],
    ['x\n=1', `"x\n'=1"`],
    ['x\t@a', `"x\t'@a"`],
    ['=1;-1', `"'=1;'-1"`],
    ['ls; cat a', '"ls; cat a"'],
    ['a\0b\u202Ec', '"a\\u{0}b\\u{202e}c"'],
    ['\u00a0=1', `"'\u00a0=1"`],
    ['\ufeff=1', `"'\\u{feff}=1"`],
    ['é漢', '"é漢"'],
  ])('writes %j as one harmless cell', (value, cell) => {
    expect(csvText(value)).toBe(cell);
  });
});

it('stays fast on text built to slow down the pattern', () => {
  const started = performance.now();
  for (const part of [';', '\t', '\n', ' ', ';"', '; ']) csvText(`x${part.repeat(200_000)}`);
  expect(performance.now() - started).toBeLessThan(2000);
});

describe('writing', () => {
  it('waits for a slow reader without collecting listeners', async () => {
    const out = new PassThrough({ highWaterMark: 1024 });
    let produced = 0,
      rows = '';
    const done = writeCsv(
      out,
      (async function* () {
        for (; produced < 40; produced++) yield [event, event];
      })(),
    );
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(produced).toBeLessThan(5);
    out.on('data', (chunk: Buffer) => {
      rows += chunk.toString();
    });
    await done;
    await new Promise((resolve) => out.once('end', resolve));
    expect(rows.split('\r\n')).toHaveLength(82);
    expect(out.listenerCount('close')).toBeLessThan(3);
  });
  it('ends a download whose reader stalls, or that takes too long in total', async () => {
    const stalled = new PassThrough({ highWaterMark: 1024 });
    await writeCsv(
      stalled,
      (async function* () {
        for (;;) yield [event, event];
      })(),
      { stallMs: 30, totalMs: 60_000 },
    );
    expect(stalled.destroyed).toBe(true);
    // A reader that takes a little at a time never stalls, so only the total limit ends it.
    const trickle = new PassThrough({ highWaterMark: 1024 }),
      reading = setInterval(() => {
        trickle.read();
      }, 5);
    await writeCsv(
      trickle,
      (async function* () {
        for (;;) yield [event, event];
      })(),
      { stallMs: 60_000, totalMs: 100 },
    );
    clearInterval(reading);
    expect(trickle.destroyed).toBe(true);
  });
  it('does not end a slow download that keeps reading', async () => {
    const out = new PassThrough({ highWaterMark: 1024 });
    const reading = setInterval(() => {
      out.read();
    }, 10);
    await writeCsv(
      out,
      (async function* () {
        for (let n = 0; n < 20; n++) yield [event, event];
      })(),
      { stallMs: 500, totalMs: 60_000 },
    );
    clearInterval(reading);
    expect(out.destroyed).toBe(false);
    expect(out.writableEnded).toBe(true);
  });
  it('stops reading when the reader leaves', async () => {
    const out = new PassThrough({ highWaterMark: 1024 });
    let produced = 0;
    const done = writeCsv(
      out,
      (async function* () {
        for (; produced < 1000; produced++) yield [event, event];
      })(),
    );
    setTimeout(() => out.destroy(), 20);
    await done;
    expect(produced).toBeLessThan(10);
  });
});
