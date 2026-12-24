import { argon2, randomBytes, timingSafeEqual, type Argon2Parameters } from 'node:crypto';
import { promisify } from 'node:util';

export const MIN_PASSWORD_LENGTH = 12,
  MAX_PASSWORD_LENGTH = 128;
// OWASP's recommended minimum for Argon2id. More memory would not fit the container's limit comfortably.
const PARAMETERS = { memory: 19_456, passes: 2, parallelism: 1, tagLength: 32 } as const;
const encoded = /^\$argon2id\$v=19\$m=(\d{1,6}),t=(\d{1,2}),p=(\d)\$([A-Za-z0-9+/]{22,86})\$([A-Za-z0-9+/]{43,86})$/;

const run = promisify(argon2) as (algorithm: 'argon2id', parameters: Argon2Parameters) => Promise<Buffer>;
let previous: Promise<unknown> = Promise.resolve();
/** One at a time, so that parallel sign-ins cannot multiply the memory used. */
function derive(parameters: Argon2Parameters): Promise<Buffer> {
  const result = previous.then(() => run('argon2id', parameters));
  previous = result.catch(() => {});
  return result;
}
const text = (value: Buffer): string => value.toString('base64').replace(/=+$/, '');

export async function hashPassword(password: string): Promise<string> {
  const nonce = randomBytes(16);
  const tag = await derive({ message: password.normalize('NFKC'), nonce, ...PARAMETERS });
  return `$argon2id$v=19$m=${PARAMETERS.memory},t=${PARAMETERS.passes},p=${PARAMETERS.parallelism}$${text(nonce)}$${text(tag)}`;
}
// Never matches; verified for unknown users so that they take as long as known ones.
const PLACEHOLDER = `$argon2id$v=19$m=${PARAMETERS.memory},t=${PARAMETERS.passes},p=${PARAMETERS.parallelism}$${text(randomBytes(16))}$${text(randomBytes(32))}`;

export async function verifyPassword(password: string, stored: string | null): Promise<boolean> {
  const match = encoded.exec(stored ?? PLACEHOLDER);
  if (!match) throw new Error('Unusable password hash');
  const expected = Buffer.from(match[5]!, 'base64');
  const actual = await derive({
    message: password.normalize('NFKC'),
    nonce: Buffer.from(match[4]!, 'base64'),
    memory: Number(match[1]),
    passes: Number(match[2]),
    parallelism: Number(match[3]),
    tagLength: expected.length,
  });
  return timingSafeEqual(actual, expected) && stored !== null;
}
