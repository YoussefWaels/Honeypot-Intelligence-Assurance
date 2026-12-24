import { describe, expect, it } from 'vitest';
import { MASK, maskEvent } from '../src/modules/intelligence/masking.js';

const text = (message: string, attributes: unknown = {}): string | null => maskEvent(message, attributes).message;

describe('event masking', () => {
  it('masks passwords in fields and wherever the same value appears', () => {
    const { message, attributes } = maskEvent('login attempt [root/hunter22] failed', {
      eventid: 'cowrie.login.failed',
      username: 'root',
      password: 'hunter22',
      message: 'login attempt [root/hunter22] failed',
      copy: ['x hunter22 y'],
      logdata: { USERNAME: 'admin', PASSWORD: 'p', nested: { api_key: { a: 'deep-value' } } },
      port: 22,
    });
    expect(message).toBe(`login attempt [${MASK}] failed`);
    expect(attributes).toEqual({
      eventid: 'cowrie.login.failed',
      username: 'root',
      password: MASK,
      message: `login attempt [${MASK}] failed`,
      copy: [`x ${MASK} y`],
      logdata: { USERNAME: 'admin', PASSWORD: MASK, nested: { api_key: MASK } },
      port: 22,
    });
  });
  it('masks short passwords and those with brackets or slashes in login messages', () => {
    for (const pair of ['a/b', 'root/', 'ro]ot/pa]ss', 'x/y/z', 'root/new\nline'])
      expect(text(`login attempt [${pair}] failed`)).toBe(`login attempt [${MASK}] failed`);
    expect(text('login attempt [root/never closed')).toBe(`login attempt [${MASK}]`);
  });
  it('does not reveal that a user name equals the password', () => {
    expect(maskEvent(null, { username: 'administrator', password: 'administrator' }).attributes).toEqual({
      username: 'administrator',
      password: MASK,
    });
  });
  it.each([
    ['curl http://bob:s3cr3t@host/x', 's3cr3t'],
    ['Authorization: Basic Ym9iOnMzY3IzdA==', 'Ym9iOnMzY3IzdA'],
    ['header bearer abc.def.ghi', 'abc.def.ghi'],
    ['mysql --password=hidden1 db', 'hidden1'],
    ['PASSWORD="two words" next', 'two words'],
    ["{'token': 'abc123'}", 'abc123'],
    ['tool --token abc123', 'abc123'],
    ['echo "root:newpass"|chpasswd', 'newpass'],
    ['echo newpass | passwd --stdin root', 'newpass'],
    ['sshpass -p newpass ssh h', 'newpass'],
    ['echo -e "admin\\nNewSecret9\\nNewSecret9"|passwd|bash', 'NewSecret9'],
    ['(echo NewSecret9; echo NewSecret9) | sudo passwd root', 'NewSecret9'],
    ['echo NewSecret9 | /usr/bin/passwd', 'NewSecret9'],
    ['passwd root <<< NewSecret9', 'NewSecret9'],
    ['curl -u bob:NewSecret9 http://h/', 'NewSecret9'],
    ['curl --user "bob:NewSecret9" http://h/', 'NewSecret9'],
    ['mysql -uroot -pNewSecret9 db', 'NewSecret9'],
    ['useradd -m -p NewSecret9 x', 'NewSecret9'],
    ["usermod -p 'NewSecret9' x", 'NewSecret9'],
    ['-----BEGIN OPENSSH PRIVATE KEY-----\nabc', 'abc'],
    ['INPUT (passwd): newpass', 'newpass'],
  ])('masks %s', (input, secret) => {
    const masked = text(input);
    expect(masked).toContain(MASK);
    expect(masked).not.toContain(secret);
  });
  it('masks what was typed at a password prompt', () => {
    expect(maskEvent(null, { realm: 'passwd', input: 'abc' }).attributes).toEqual({ realm: 'passwd', input: MASK });
  });
  it('leaves ordinary activity readable', () => {
    for (const message of [
      'CMD: uname -a; cat /etc/passwd',
      'New connection: 192.0.2.1:4000 (192.0.2.2:2222)',
      'Remote SSH version: SSH-2.0-Go',
      'wget http://host/a.sh',
      'CMD: mkdir -p /tmp/a; cat /etc/passwd | grep root',
      'CMD: ps | grep passwd',
      'CMD: sort -u a:b',
      'CMD: ls -u /tmp',
    ])
      expect(text(message)).toBe(message);
  });
  it('keeps hostile markup as inert text and tolerates unusual structures', () => {
    const hostile = JSON.parse(
      '{"__proto__":{"polluted":true},"constructor":"<script>alert(1)</script>","password":null,"n":{"secret":["a",{"b":1}]}}',
    ) as unknown;
    const { attributes } = maskEvent('<img src=x onerror=alert(1)>', hostile);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(attributes).toMatchObject({ constructor: '<script>alert(1)</script>', password: null, n: { secret: MASK } });
    let deep: unknown = 'secret-value';
    for (let i = 0; i < 5000; i++) deep = [deep];
    expect(JSON.stringify(maskEvent(null, { deep }).attributes)).not.toContain('secret-value');
  });
  it('stays fast on input built to slow down patterns', () => {
    const started = performance.now();
    for (const part of [
      'passwd ',
      'password="',
      "token='",
      '://a',
      'login attempt [',
      'basic ',
      '-pass ',
      'password=',
      '| ',
      '|sudo ',
      'mysql ',
      'useradd ',
      '-u a',
      'passwd <',
      ' -p',
      'INPUT (',
      ']',
      ' ',
    ])
      maskEvent(part.repeat(260_000 / part.length), { password: 'aaaa', other: 'a'.repeat(200_000) });
    expect(performance.now() - started).toBeLessThan(5000);
  });
});
