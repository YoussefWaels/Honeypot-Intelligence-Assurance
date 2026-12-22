import { createServer } from 'node:http';
import { createLogger } from './logger.js';
import { SessionRepository, UserRepository } from './modules/auth/repository.js';
import { SignInLimiter } from './modules/auth/sign-in-limiter.js';
import { createDatabasePool } from './modules/database/pool.js';
import { createWebApp } from './modules/web/app.js';
import { webConfigSchema } from './modules/web/config.js';
import { loadPages, type Pages } from './modules/web/pages.js';
import { createServices } from './modules/web/services.js';

/** The web interface and its API. It shares no process, port, network or database role with event ingestion. */
function start(): void {
  const config = webConfigSchema.safeParse(process.env);
  if (!config.success) {
    createLogger().error({ variables: config.error.issues.map((issue) => issue.path.join('.')) }, 'Invalid environment variables');
    process.exitCode = 1;
    return;
  }
  const c = config.data, log = createLogger(c.LOG_LEVEL);
  let pages: Pages | undefined;
  try {
    pages = c.WEB_PAGES_DIRECTORY ? loadPages(c.WEB_PAGES_DIRECTORY) : undefined;
  } catch {
    log.error('The built frontend could not be read');
    process.exitCode = 1;
    return;
  }
  let pool: ReturnType<typeof createDatabasePool>;
  try {
    // Compiling a page's statistics query takes seconds with half a CPU. Running it takes milliseconds.
    pool = createDatabasePool({ host: c.DATABASE_HOST, port: c.DATABASE_PORT, database: c.DATABASE_NAME, user: c.DATABASE_USER, passwordFile: c.DATABASE_PASSWORD_FILE, max: 3, settings: '-c jit=off' });
  } catch {
    log.error('Invalid database configuration');
    process.exitCode = 1;
    return;
  }
  const app = createWebApp({ services: createServices(pool), users: new UserRepository(pool), sessions: new SessionRepository(pool), limiter: new SignInLimiter(),
    origins: c.WEB_ORIGINS, pages, log, ready: async () => { await pool.query('SELECT 1 FROM hia.web_sessions LIMIT 1'); return true; } });
  const server = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, app);
  server.maxConnections = 50;
  server.on('error', (error: NodeJS.ErrnoException) => { log.error({ code: error.code }, 'HTTP server error'); void pool.end(); process.exitCode = 1; });
  server.listen(c.PORT, c.HOST, () => { log.info({ host: c.HOST, port: c.PORT }, 'Web API listening'); });

  let stopping = false;
  const stop = (): void => {
    if (stopping) return;
    stopping = true;
    setTimeout(() => { server.closeAllConnections(); }, 10_000).unref();
    server.close(() => { void pool.end(); });
  };
  process.once('SIGTERM', stop);
  process.once('SIGINT', stop);
}
start();
