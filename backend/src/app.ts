import express, { type Express } from 'express';
import { TLSSocket } from 'node:tls';
import { createHash } from 'node:crypto';
import { createIngestionRouter, type IngestionOptions } from './modules/ingestion/router.js';
import { type LaboratoryIngestionSink } from './modules/ingestion/sink.js';

export function createApp(
  options: {
    ingestion?: IngestionOptions;
    laboratoryReport?: LaboratoryIngestionSink;
    databaseReady?: () => Promise<boolean>;
  } = {},
): Express {
  const app = express();

  app.disable('x-powered-by');

  app.get('/health', (_request, response) => {
    response.status(200).json({ status: 'ok' });
  });

  app.get('/ready', async (_request, response) => {
    const ready = options.databaseReady ? await options.databaseReady().catch(() => false) : false;
    response
      .status(ready ? 200 : 503)
      .json({ status: ready ? 'ready' : 'unavailable', database: ready ? 'ready' : 'unavailable' });
  });

  app.use('/api/v1/ingestion', createIngestionRouter(options.ingestion ?? { sources: [] }));

  const report = options.laboratoryReport;
  if (report) {
    app.get('/api/v1/laboratory/report', (request, response) => {
      const address = request.socket.remoteAddress;
      if (
        !(request.socket instanceof TLSSocket) ||
        !request.socket.encrypted ||
        (address !== '127.0.0.1' && address !== '::1' && address !== '::ffff:127.0.0.1')
      ) {
        response.status(404).json({ error: 'Not found' });
        return;
      }
      const events = report.snapshot().map(({ sourceId, sourceType, receivedAt, rawEvent }) => ({
        sourceId,
        sourceType,
        receivedAt,
        sha256: createHash('sha256').update(rawEvent, 'utf8').digest('hex'),
      }));
      response.set('Cache-Control', 'no-store').json({ count: events.length, events });
    });
  }

  app.use((_request, response) => {
    response.status(404).json({ error: 'Not found' });
  });

  return app;
}
