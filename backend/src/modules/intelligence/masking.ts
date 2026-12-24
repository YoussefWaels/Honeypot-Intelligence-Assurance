export const MASK = '[masked]';
const MAX_DEPTH = 40;
/** Shorter values would match ordinary text; where they appear in a known message format, the format rules mask them. */
const MIN_REPEATED = 4;

const secretKey =
  /pass(word|wd|phrase|code)?$|^pwd$|secret|token|credential|authorization|cookie|(api|private)[_-]?key/i;
const userKey = /^user(name)?$/i;
/** Commands that set or carry a password in forms that cannot be separated reliably from the rest of the text. */
const passwordCommand =
  /\bchpasswd\b|\bsshpass\b|\|\s{0,5}(?:(?:sudo|busybox)\s{1,5}){0,2}(?:(?:\/usr)?\/bin\/)?passwd\b|\bpasswd\b[^|;&\n]{0,100}<<|-----BEGIN [A-Z ]{0,30}PRIVATE KEY/;
/** Short options that carry a password only in these commands. */
const commandOptions = [
  [/\bcurl\b/, /(\s(?:-[uU]\s{0,5}|--(?:proxy-)?user[\s=]{1,5}))("[^"]*"|'[^']*'|\S+)/g],
  [/\b(?:mysql|mariadb)/, /(\s-p)("[^"]*"|'[^']*'|\S+)/g],
  [/\b(?:useradd|usermod)\b/, /(\s-p\s{0,5})("[^"]*"|'[^']*'|\S+)/g],
] as const;

/** Masks credential-like parts of untrusted text. Every pattern takes linear time. */
function maskText(text: string, secrets: readonly string[]): string {
  if (passwordCommand.test(text) || (text.includes('passwd') && text.includes('--stdin'))) return MASK;
  // Cowrie puts the password in this message. A user name can contain "/" or "]", so everything up to the last bracket goes.
  const login = text.indexOf('login attempt [');
  let result =
    login < 0
      ? text
      : `${text.slice(0, login)}login attempt [${MASK}]${text.includes(']', login) ? text.slice(text.lastIndexOf(']') + 1) : ''}`;
  result = result
    .replace(/^INPUT \([^)]{0,100}\):[^]*/, `INPUT: ${MASK}`)
    .replace(/:\/\/[^/\s@]{1,500}@/g, `://${MASK}@`)
    .replace(/\b(basic|bearer|digest)\s{1,5}[a-z0-9+/=._~-]{6,}/gi, `$1 ${MASK}`)
    .replace(
      /((?:pass(?:word|wd|phrase|code)?|pwd|secret|token|api[_-]?key)["']?\s{0,5}[=:]\s{0,5})("[^"]*"|'[^']*'|[^\s&;,]+)/gi,
      `$1${MASK}`,
    )
    .replace(/(--?(?:pass(?:word|wd)?|token|secret)\s{1,5})\S+/gi, `$1${MASK}`);
  for (const [command, option] of commandOptions)
    if (command.test(result)) result = result.replace(option, `$1${MASK}`);
  for (const secret of secrets) result = result.replaceAll(secret, MASK);
  return result;
}

function collectSecrets(value: unknown, found: Set<string>, secret = false, depth = 0): void {
  if (depth > MAX_DEPTH) return;
  if (typeof value === 'string') {
    if (secret && value.length >= MIN_REPEATED && found.size < 20) found.add(value);
    return;
  }
  if (value && typeof value === 'object')
    for (const [key, item] of Object.entries(value))
      collectSecrets(item, found, secret || secretKey.test(key), depth + 1);
}
function maskValue(value: unknown, secrets: readonly string[], depth = 0): unknown {
  if (depth > MAX_DEPTH) return '[nested too deeply]';
  if (typeof value === 'string') return maskText(value, secrets);
  if (Array.isArray(value)) return value.map((item) => maskValue(item, secrets, depth + 1));
  if (!value || typeof value !== 'object') return value;
  // Cowrie records what is typed at a prompt, such as passwd, together with a realm.
  const prompt = typeof (value as Record<string, unknown>).realm === 'string';
  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => {
      if (item === null || item === '') return [key, item];
      if (secretKey.test(key) || (prompt && key === 'input')) return [key, MASK];
      // Not compared with the password, because masking only a matching user name would reveal that they are the same.
      return [
        key,
        userKey.test(key) && typeof item === 'string' ? maskText(item, []) : maskValue(item, secrets, depth + 1),
      ];
    }),
  );
}

/** Longest first, so a secret that contains another is replaced whole. */
function secretsOf(attributes: unknown): string[] {
  const secrets = new Set<string>();
  collectSecrets(attributes, secrets);
  return [...secrets].sort((a, b) => b.length - a.length);
}
/** The message as `maskEvent` returns it, for lists. It needs the event's complete message and attributes. */
export const maskMessage = (message: string | null, attributes: unknown): string | null =>
  message === null ? null : maskText(message, secretsOf(attributes));
/**
 * Masks credential-like values in one captured event. It recognizes known field names, message formats and common
 * patterns, so an unusual secret in free text can remain. The result is still untrusted text.
 */
export function maskEvent(
  message: string | null,
  attributes: unknown,
): { message: string | null; attributes: unknown } {
  const ordered = secretsOf(attributes);
  return { message: message === null ? null : maskText(message, ordered), attributes: maskValue(attributes, ordered) };
}
