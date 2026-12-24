import { EventEmitter } from 'node:events';
import type pg from 'pg';
import { describe, expect, it, vi } from 'vitest';
import { hashPassword, verifyPassword } from '../src/modules/auth/password.js';
import { promptHidden } from '../src/modules/auth/prompt.js';
import { csrfToken, SessionRepository, usernameSchema } from '../src/modules/auth/repository.js';
import { SignInLimiter } from '../src/modules/auth/sign-in-limiter.js';

describe('password hashing', () => {
  it('uses salted Argon2id and verifies only the right password', async () => {
    const [a, b] = await Promise.all([hashPassword('correct horse battery'), hashPassword('correct horse battery')]);
    expect(a).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    expect(a).not.toBe(b);
    expect(a).not.toContain('correct');
    expect(await verifyPassword('correct horse battery', a)).toBe(true);
    expect(await verifyPassword('Correct horse battery', a)).toBe(false);
  });
  it('does the same work for an unknown user, and never accepts one', async () => {
    expect(await verifyPassword('anything', null)).toBe(false);
    await expect(verifyPassword('x', 'plaintext')).rejects.toThrow('Unusable password hash');
  });
});

describe('sign-in limiter', () => {
  it('limits one user name, tells when to retry, and recovers after the window', () => {
    let now = 0;
    const limiter = new SignInLimiter({ perUser: 3, total: 10, windowMs: 60_000 }, () => now);
    for (let i = 0; i < 3; i++) {
      expect(limiter.begin('a').allowed).toBe(true);
      now += 1000;
    }
    expect(limiter.begin('a')).toEqual({ allowed: false, retryAfterSeconds: 57 });
    expect(limiter.begin('b').allowed).toBe(true);
    now = 60_000;
    expect(limiter.begin('a').allowed).toBe(true);
    expect(limiter.begin('a').allowed).toBe(false);
  });
  it('limits attempts spread over many user names', () => {
    const limiter = new SignInLimiter({ perUser: 3, total: 10, windowMs: 60_000 }, () => 0);
    for (let i = 0; i < 10; i++) expect(limiter.begin(`user${i}`).allowed).toBe(true);
    expect(limiter.begin('another').allowed).toBe(false);
  });
  it('forgets earlier failures of a user who signs in', () => {
    const limiter = new SignInLimiter({ perUser: 2, total: 10, windowMs: 60_000 }, () => 0);
    limiter.begin('a');
    limiter.begin('a');
    limiter.succeeded('a');
    expect(limiter.begin('a').allowed).toBe(true);
  });
});

describe('sessions', () => {
  it('stores only a hash of a random token', async () => {
    const query = vi.fn(async (_sql: string, _parameters: unknown[]) => ({ rowCount: 1, rows: [] }));
    const sessions = new SessionRepository({ query } as unknown as Pick<pg.Pool, 'query'>);
    const token = await sessions.create('user'),
      other = await sessions.create('user');
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(token).not.toBe(other);
    expect(JSON.stringify(query.mock.calls)).not.toContain(token);
    const stored = query.mock.calls.find(([sql]) => sql.startsWith('INSERT'))![1][0];
    expect(Buffer.isBuffer(stored) && stored.length).toBe(32);
  });
  it('does not query for a malformed token', async () => {
    const query = vi.fn();
    const sessions = new SessionRepository({ query } as unknown as Pick<pg.Pool, 'query'>);
    for (const token of ['', 'short', `${'a'.repeat(42)}'`, 'a'.repeat(5000)])
      expect(await sessions.use(token)).toBeNull();
    expect(query).not.toHaveBeenCalled();
  });
  it('derives a different CSRF token for every session, which does not reveal the session token', () => {
    expect(csrfToken('a')).not.toBe(csrfToken('b'));
    expect(csrfToken('a'.repeat(43))).not.toContain('aaaa');
  });
});

describe('user command', () => {
  it('accepts only plain user names', () => {
    expect(usernameSchema.parse('Admin.One')).toBe('admin.one');
    for (const name of ['ab', '-admin', 'a b c', 'x'.repeat(33), "a';--", '<b>admin'])
      expect(usernameSchema.safeParse(name).success).toBe(false);
  });
  it('reads a password without showing it, including corrections and text pasted for the next prompt', async () => {
    const raw: boolean[] = [],
      shown: string[] = [];
    const terminal = Object.assign(new EventEmitter(), {
      setRawMode: (on: boolean) => {
        raw.push(on);
        return terminal;
      },
      resume: () => terminal,
      pause: () => terminal,
    }) as unknown as Parameters<typeof promptHidden>[1] & EventEmitter;
    const first = promptHidden('Password: ', terminal, (text) => shown.push(text));
    terminal.emit('data', Buffer.from('secrex\u007ft-ü'));
    terminal.emit('data', Buffer.from('!\rsecond\r'));
    expect(await first).toBe('secret-ü!');
    expect(await promptHidden('Repeat: ', terminal, (text) => shown.push(text))).toBe('second');
    expect(shown.join('')).toBe('Password: \nRepeat: \n');
    expect(raw).toEqual([true, false, true, false]);
    const cancelled = promptHidden('Password: ', terminal, () => {});
    terminal.emit('data', Buffer.from('abc\u0003'));
    await expect(cancelled).rejects.toThrow('Cancelled');
    expect(terminal.listenerCount('data')).toBe(0);
  });
});
