import { createApp } from './app.js';
import { validateEnvironment } from './config/env.js';
import { createLogger } from './logger.js';
import { RabbitPublisher } from './modules/messaging/publisher.js';
import { ingestionSourcesSchema } from './modules/ingestion/sources.js';
import { readFileSync } from 'node:fs';
import { createServer as createHttpsServer } from 'node:https';
import { createServer as createHttpServer } from 'node:http';

function startServer(): void {
  const result = validateEnvironment(process.env);

  if (!result.success) {
    const logger = createLogger();
    const variables = result.error.issues.map((issue) => issue.path.join('.'));

    logger.error({ variables }, 'Invalid environment variables');
    process.exitCode = 1;
    return;
  }

  const { HOST, PORT, LOG_LEVEL, INGESTION_SINK, INGESTION_SOURCES, INGESTION_SOURCES_FILE,
    TLS_CERT_FILE, TLS_KEY_FILE, RABBITMQ_HOST, RABBITMQ_PORT,
    RABBITMQ_USER, RABBITMQ_VHOST, RABBITMQ_PASSWORD_FILE } = result.data;
  const logger = createLogger(LOG_LEVEL);
  try {
    const sources = INGESTION_SOURCES_FILE
      ? ingestionSourcesSchema.parse(JSON.parse(readFileSync(INGESTION_SOURCES_FILE, 'utf8')))
      : INGESTION_SOURCES ?? [];
    if (INGESTION_SINK === 'rabbitmq' && !sources.length) throw new Error('Empty registry');
    let publisher: RabbitPublisher | undefined;
    if (RABBITMQ_HOST && RABBITMQ_USER && RABBITMQ_VHOST && RABBITMQ_PASSWORD_FILE) {
      const password = readFileSync(RABBITMQ_PASSWORD_FILE, 'utf8').trim();
      if (!password) throw new Error('Missing messaging credential');
      publisher = new RabbitPublisher({ hostname: RABBITMQ_HOST, port: RABBITMQ_PORT ?? 5672,
        username: RABBITMQ_USER, vhost: RABBITMQ_VHOST, password });
    }
    const app = createApp({ ingestion: { sources, sink: INGESTION_SINK === 'rabbitmq' ? publisher : undefined } });
    const server = TLS_CERT_FILE && TLS_KEY_FILE
      ? createHttpsServer({ cert: readFileSync(TLS_CERT_FILE), key: readFileSync(TLS_KEY_FILE), minVersion: 'TLSv1.2' }, app)
      : createHttpServer(app);
    server.listen(PORT, HOST, () => {
      logger.info({ host: HOST, port: PORT }, TLS_CERT_FILE ? 'HTTPS server listening' : 'HTTP server listening');
    });
    publisher?.start();

    let stopping = false;
    const shutdown = (): void => {
      if (stopping) return;
      stopping = true;
      const timer = setTimeout(() => { server.closeAllConnections(); void publisher?.close(); }, 15000);
      timer.unref();
      server.close(() => { clearTimeout(timer); void publisher?.close(); });
    };
    process.once('SIGTERM', shutdown);
    process.once('SIGINT', shutdown);

    server.on('error', (error: NodeJS.ErrnoException) => {
      logger.error({ code: error.code }, 'HTTP server error');
      void publisher?.close();
      process.exitCode = 1;
    });
  } catch {
    logger.error('Invalid TLS, messaging, or ingestion source configuration');
    process.exitCode = 1;
  }
}

startServer();
