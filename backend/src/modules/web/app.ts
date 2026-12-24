import { timingSafeEqual } from 'node:crypto';
import express, {
  type CookieOptions,
  type ErrorRequestHandler,
  type Express,
  type Request,
  type Response,
} from 'express';
import { AssuranceError } from '../assurance/model.js';
import { verifyPassword } from '../auth/password.js';
import {
  ADMINISTRATOR,
  csrfToken,
  SESSION_LIMITS,
  type Session,
  type SessionRepository,
  type UserRepository,
} from '../auth/repository.js';
import type { SignInLimiter } from '../auth/sign-in-limiter.js';
import { HoneypotError } from '../honeypots/operations.js';
import { SelectionTooLargeError } from '../intelligence/correlation.js';
import { servePages, type Pages } from './pages.js';
import { createRoutes, type WebServices } from './routes.js';
import { ApiError, emptyQuery, parse, signInBody } from './validation.js';

export interface WebOptions {
  services: WebServices;
  users: Pick<UserRepository, 'findForSignIn'>;
  sessions: Pick<SessionRepository, 'create' | 'use' | 'peek' | 'end'>;
  limiter: Pick<SignInLimiter, 'begin' | 'succeeded'>;
  origins: readonly string[];
  ready: () => Promise<boolean>;
  /** The built frontend. Without it there is only the API. */
  pages?: Pages;
  log: {
    info(details: object, message: string): void;
    warn(details: object, message: string): void;
    error(details: object, message: string): void;
  };
  now?: () => number;
}

export const SESSION_COOKIE = 'hia_session',
  CSRF_HEADER = 'X-CSRF-Token',
  BACKGROUND_HEADER = 'X-Background';
const cookie: CookieOptions = { httpOnly: true, secure: true, sameSite: 'strict', path: '/api' };
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function sessionToken(request: Request): string {
  const pair = (request.headers.cookie ?? '')
    .split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith(`${SESSION_COOKIE}=`));
  return pair?.slice(SESSION_COOKIE.length + 1) ?? '';
}
function same(actual: string, expected: string): boolean {
  const a = Buffer.from(actual),
    b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}
const describe = (session: Session, token: string): object => ({
  user: { username: session.user.username, role: session.user.role },
  csrfToken: csrfToken(token),
  expiresAt: session.expiresAt,
  idleExpiresAt: session.idleExpiresAt,
});

export function createWebApp({
  services,
  users,
  sessions,
  limiter,
  origins,
  ready,
  pages,
  log,
  now = Date.now,
}: WebOptions): Express {
  const app = express();
  app.disable('x-powered-by');
  app.disable('etag');
  // Captured text can hold markup. Escaping it keeps a response harmless even if something treats it as a page.
  app.set('json escape', true);
  app.set('query parser', 'simple');
  app.use((_request, response, next) => {
    response.set({
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
      'Cross-Origin-Resource-Policy': 'same-origin',
    });
    next();
  });

  app.get('/health', (_request, response) => {
    response.json({ status: 'ok' });
  });
  app.get('/ready', async (_request, response) => {
    const available = await ready().catch(() => false);
    response.status(available ? 200 : 503).json({ status: available ? 'ready' : 'unavailable' });
  });

  const hosts = new Set(origins.map((origin) => new URL(origin).host));
  app.use((request, _response, next) => {
    // A foreign host name means another site's name was pointed at this computer.
    if (!hosts.has((request.headers.host ?? '').toLowerCase())) throw new ApiError(421, 'unknown_host');
    if (!SAFE_METHODS.has(request.method)) {
      const { origin } = request.headers;
      if ((origin !== undefined && !origins.includes(origin)) || request.headers['sec-fetch-site'] === 'cross-site')
        throw new ApiError(403, 'forbidden_origin');
    }
    next();
  });

  const api = express.Router();
  const body = express.json({ limit: '4kb', strict: true });

  api.post('/auth/sign-in', body, async (request, response) => {
    parse(emptyQuery, request.query);
    // A form on another site cannot send this content type.
    if (!request.is('application/json')) throw new ApiError(415, 'unsupported_media_type');
    const { username: entered, password } = parse(signInBody, request.body);
    const username = entered.toLowerCase();
    const attempt = limiter.begin(username);
    if (!attempt.allowed) {
      log.warn({}, 'Sign-in refused by the rate limit');
      response.set('Retry-After', String(attempt.retryAfterSeconds));
      throw new ApiError(429, 'too_many_attempts');
    }
    const user = username.includes('\0') ? null : await users.findForSignIn(username);
    if (!(await verifyPassword(password, user?.passwordHash ?? null)) || !user) {
      // The user name is not logged, because people sometimes type a password there.
      log.warn({}, 'Sign-in failed');
      throw new ApiError(401, 'invalid_credentials');
    }
    limiter.succeeded(username);
    const previous = sessionToken(request);
    if (previous) await sessions.end(previous);
    const token = await sessions.create(user.userId),
      session = await sessions.use(token);
    if (!session) throw new Error('Session unavailable');
    log.info({ userId: user.userId }, 'Signed in');
    response
      .cookie(SESSION_COOKIE, token, { ...cookie, maxAge: SESSION_LIMITS.absoluteSeconds * 1000 })
      .json(describe(session, token));
  });

  // Everything below needs a session, including paths that do not exist.
  api.use(async (request, response, next) => {
    // A page that repeats a request by itself says so, because only a person's activity may extend the session.
    const background = request.method === 'GET' && request.get(BACKGROUND_HEADER) === '1';
    const token = sessionToken(request),
      session = token ? await (background ? sessions.peek(token) : sessions.use(token)) : null;
    if (!session) {
      if (token) response.clearCookie(SESSION_COOKIE, cookie);
      throw new ApiError(401, 'unauthenticated');
    }
    if (session.user.role !== ADMINISTRATOR) throw new ApiError(403, 'forbidden');
    if (!SAFE_METHODS.has(request.method) && !same(request.get(CSRF_HEADER) ?? '', csrfToken(token)))
      throw new ApiError(403, 'invalid_csrf_token');
    response.locals.session = session;
    response.locals.token = token;
    next();
  });
  api.get('/auth/session', (_request, response) => {
    response.json(describe(response.locals.session as Session, response.locals.token as string));
  });
  api.post('/auth/sign-out', async (_request, response) => {
    await sessions.end(response.locals.token as string);
    log.info({ userId: (response.locals.session as Session).user.userId }, 'Signed out');
    response.clearCookie(SESSION_COOKIE, cookie).status(204).end();
  });
  api.use(
    body,
    createRoutes(
      services,
      (response, action, details) => {
        log.info({ userId: (response.locals.session as Session).user.userId, ...details }, action);
      },
      now,
    ),
  );
  app.use('/api/v1', api);
  if (pages) app.use(servePages(pages));
  app.use(() => {
    throw new ApiError(404, 'not_found');
  });

  // Express recognizes an error handler by its four parameters.
  const onError: ErrorRequestHandler = (error: unknown, _request, response: Response, _next) => {
    // Error text can contain captured data or connection details, so only its type is logged.
    const kind = {
      type: error instanceof Error ? error.name : typeof error,
      code: (error as { code?: unknown } | null)?.code ?? null,
    };
    // Express's own handler would print the whole error. Breaking the connection shows that the file is incomplete.
    if (response.headersSent) {
      log.error(kind, 'Response failed');
      response.destroy();
      return;
    }
    const { status, code, fields } = toApiError(error);
    if (status >= 500) log.error(kind, 'Request failed');
    response.status(status).json({ error: code, ...(fields && { fields }) });
  };
  app.use(onError);
  return app;
}

function toApiError(error: unknown): ApiError {
  if (error instanceof ApiError) return error;
  if (error instanceof AssuranceError)
    return error.kind === 'not_found'
      ? new ApiError(404, 'not_found')
      : error.kind === 'conflict'
        ? new ApiError(409, 'assessment_conflict')
        : new ApiError(400, 'invalid_request');
  if (error instanceof HoneypotError) return new ApiError(error.code === 'not_found' ? 404 : 409, error.code);
  if (error instanceof SelectionTooLargeError) return new ApiError(422, 'selection_too_large');
  const { status, code } = (error ?? {}) as { status?: unknown; code?: unknown };
  // Errors from Express itself, such as an unreadable body or path.
  if (status === 413) return new ApiError(413, 'request_too_large');
  if (status === 415) return new ApiError(415, 'unsupported_media_type');
  if (typeof status === 'number' && status >= 400 && status < 500) return new ApiError(400, 'invalid_request');
  // PostgreSQL's class for values it cannot represent.
  if (typeof code === 'string' && /^22[0-9A-Z]{3}$/.test(code)) return new ApiError(400, 'invalid_request');
  return new ApiError(500, 'internal_error');
}
