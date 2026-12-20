import express, { type Express } from 'express';
import { createIngestionRouter, type IngestionOptions } from './modules/ingestion/router.js';

export function createApp(options: { ingestion?: IngestionOptions } = {}): Express {
  const app = express();

  app.disable('x-powered-by');

  app.get('/health', (_request, response) => {
    response.status(200).json({ status: 'ok' });
  });

  app.use('/api/v1/ingestion', createIngestionRouter(options.ingestion ?? { sources: [] }));

  app.use((_request, response) => {
    response.status(404).json({ error: 'Not found' });
  });

  return app;
}
