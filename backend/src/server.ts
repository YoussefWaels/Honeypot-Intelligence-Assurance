import { createApp } from './app.js';
import { validateEnvironment } from './config/env.js';
import { createLogger } from './logger.js';
import { LaboratoryIngestionSink } from './modules/ingestion/sink.js';

function startServer(): void {
  const result = validateEnvironment(process.env);

  if (!result.success) {
    const logger = createLogger();
    const variables = result.error.issues.map((issue) => issue.path.join('.'));

    logger.error({ variables }, 'Invalid environment variables');
    process.exitCode = 1;
    return;
  }

  const { HOST, PORT, LOG_LEVEL, INGESTION_SINK, INGESTION_SOURCES } = result.data;
  const logger = createLogger(LOG_LEVEL);
  const sink = INGESTION_SINK === 'laboratory' ? new LaboratoryIngestionSink() : undefined;
  const server = createApp({ ingestion: { sources: INGESTION_SOURCES ?? [], sink } }).listen(PORT, HOST, () => {
    logger.info({ host: HOST, port: PORT }, 'HTTP server listening');
  });

  server.on('error', (error: NodeJS.ErrnoException) => {
    logger.error({ code: error.code }, 'HTTP server error');
    process.exitCode = 1;
  });
}

startServer();
