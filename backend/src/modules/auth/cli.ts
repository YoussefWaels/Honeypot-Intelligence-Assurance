import { readFileSync } from 'node:fs';
import pg from 'pg';
import { hashPassword, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH } from './password.js';
import { promptHidden } from './prompt.js';
import { UserRepository, usernameSchema } from './repository.js';

const USAGE = 'Usage: create <user-name> | set-password <user-name>';

/** Operator command. It uses the administrative database credential, which the web API never receives. */
async function main(): Promise<number> {
  const [command, name, ...rest] = process.argv.slice(2);
  if ((command !== 'create' && command !== 'set-password') || !name || rest.length) {
    console.error(USAGE);
    return 2;
  }
  const username = usernameSchema.safeParse(name);
  if (!username.success) {
    console.error(
      'A user name has 3 to 32 letters, digits, dots, underscores or hyphens, and starts with a letter or digit.',
    );
    return 2;
  }
  if (!process.stdin.isTTY) {
    console.error('Run this in an interactive terminal; the password is only accepted at the prompt.');
    return 2;
  }
  const password = await promptHidden('Password: ');
  if (
    password.length < MIN_PASSWORD_LENGTH ||
    password.length > MAX_PASSWORD_LENGTH ||
    password.toLowerCase().includes(username.data)
  ) {
    console.error(`Use ${MIN_PASSWORD_LENGTH} to ${MAX_PASSWORD_LENGTH} characters that do not contain the user name.`);
    return 1;
  }
  if ((await promptHidden('Repeat the password: ')) !== password) {
    console.error('The passwords differ. Nothing was changed.');
    return 1;
  }
  const client = new pg.Client({
    host: 'postgres',
    port: 5432,
    database: 'hia',
    user: 'hia_admin',
    password: readFileSync('/run/postgres/password', 'utf8').trim(),
    connectionTimeoutMillis: 5000,
  });
  await client.connect();
  try {
    const users = new UserRepository(client as unknown as pg.Pool),
      hash = await hashPassword(password);
    const done =
      command === 'create' ? await users.create(username.data, hash) : await users.changePassword(username.data, hash);
    if (!done) {
      console.error(command === 'create' ? 'That user already exists. Nothing was changed.' : 'There is no such user.');
      return 1;
    }
    console.log(
      command === 'create'
        ? `Administrator ${username.data} created.`
        : `Password changed and sessions of ${username.data} ended.`,
    );
    return 0;
  } finally {
    await client.end();
  }
}
main().then(
  (code) => {
    process.exit(code);
  },
  () => {
    console.error('The command failed. Check that PostgreSQL is running and migrated.');
    process.exit(1);
  },
);
