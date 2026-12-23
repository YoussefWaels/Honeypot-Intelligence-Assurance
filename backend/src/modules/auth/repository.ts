import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import type pg from 'pg';
import { z } from 'zod';
import { millis } from '../database/sql.js';

export const ADMINISTRATOR = 'administrator';
export const usernameSchema = z
  .string()
  .toLowerCase()
  .regex(/^[a-z0-9][a-z0-9._-]{2,31}$/);
export const SESSION_LIMITS = { idleSeconds: 30 * 60, absoluteSeconds: 12 * 3600 } as const;

export interface User {
  userId: string;
  username: string;
  role: string;
}
export interface Session {
  user: User;
  expiresAt: string;
  idleExpiresAt: string;
}

const digest = (token: string): Buffer => createHash('sha256').update(token).digest();
/** Derived from the session token, so it needs no storage and stops working with the session. */
export const csrfToken = (token: string): string =>
  createHmac('sha256', token).update('hia-csrf-v1').digest('base64url');

/** The web role can read users but not add or change them; only the operator command can. */
export class UserRepository {
  constructor(private readonly db: Pick<pg.Pool, 'query'>) {}
  async findForSignIn(username: string): Promise<(User & { passwordHash: string }) | null> {
    const { rows } = await this.db.query(
      `SELECT user_id::text AS "userId", username, role, password_hash AS "passwordHash" FROM hia.web_users WHERE username = $1`,
      [username],
    );
    return (rows[0] as (User & { passwordHash: string }) | undefined) ?? null;
  }
  /** False if the name is taken. */
  async create(username: string, passwordHash: string): Promise<boolean> {
    const result = await this.db.query(
      `INSERT INTO hia.web_users (user_id, username, password_hash, role) VALUES ($1, $2, $3, '${ADMINISTRATOR}')
      ON CONFLICT (username) DO NOTHING`,
      [randomUUID(), usernameSchema.parse(username), passwordHash],
    );
    return result.rowCount === 1;
  }
  /** Also ends the user's sessions, in the same statement. False if there is no such user. */
  async changePassword(username: string, passwordHash: string): Promise<boolean> {
    const result = await this.db.query(
      `WITH changed AS (UPDATE hia.web_users SET password_hash = $2 WHERE username = $1 RETURNING user_id),
        ended AS (DELETE FROM hia.web_sessions WHERE user_id IN (SELECT user_id FROM changed))
      SELECT user_id FROM changed`,
      [usernameSchema.parse(username), passwordHash],
    );
    return result.rowCount === 1;
  }
}

const VALID = `s.token_sha256 = $1 AND u.user_id = s.user_id AND clock_timestamp() < s.expires_at AND clock_timestamp() < s.last_seen_at + $2::integer * interval '1 second'`;
const SESSION = `u.user_id::text AS "userId", u.username, u.role, ${millis('s.expires_at')} AS "expiresAt",
  ${millis("LEAST(s.expires_at, s.last_seen_at + $2::integer * interval '1 second')")} AS "idleExpiresAt"`;
export class SessionRepository {
  constructor(
    private readonly db: Pick<pg.Pool, 'query'>,
    private readonly limits: { idleSeconds: number; absoluteSeconds: number } = SESSION_LIMITS,
  ) {}
  /** Returns the token, which is not stored. */
  async create(userId: string): Promise<string> {
    const token = randomBytes(32).toString('base64url');
    await this.db.query(
      "DELETE FROM hia.web_sessions WHERE clock_timestamp() >= expires_at OR clock_timestamp() >= last_seen_at + $1::integer * interval '1 second'",
      [this.limits.idleSeconds],
    );
    await this.db.query(
      "INSERT INTO hia.web_sessions (token_sha256, user_id, expires_at) VALUES ($1, $2, clock_timestamp() + $3::integer * interval '1 second')",
      [digest(token), userId, this.limits.absoluteSeconds],
    );
    return token;
  }
  /** Finds an unexpired session and extends its idle time, never beyond its absolute limit. */
  use(token: string): Promise<Session | null> {
    return this.find(
      token,
      `UPDATE hia.web_sessions s SET last_seen_at = clock_timestamp() FROM hia.web_users u WHERE ${VALID} RETURNING ${SESSION}`,
    );
  }
  /** The same without extending it, for requests that a page repeats by itself. */
  peek(token: string): Promise<Session | null> {
    return this.find(token, `SELECT ${SESSION} FROM hia.web_sessions s, hia.web_users u WHERE ${VALID}`);
  }
  private async find(token: string, sql: string): Promise<Session | null> {
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
    const { rows } = await this.db.query(sql, [digest(token), this.limits.idleSeconds]);
    if (!rows[0]) return null;
    const { expiresAt, idleExpiresAt, ...user } = rows[0] as User & { expiresAt: string; idleExpiresAt: string };
    return { user, expiresAt, idleExpiresAt };
  }
  async end(token: string): Promise<void> {
    await this.db.query('DELETE FROM hia.web_sessions WHERE token_sha256 = $1', [digest(token)]);
  }
}
