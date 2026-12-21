import { isUtf8 } from 'node:buffer';
import express, { Router, type ErrorRequestHandler, type RequestHandler } from 'express';
import { type ParamsDictionary, type Query } from 'express-serve-static-core';
import { createSourceAuthenticator, type IngestionSource, type TrustedSource } from './sources.js';
import { batchSchema, INGESTION_LIMITS, recordSchema, type RejectionCode } from './validation.js';
import { type IngestionSink } from './sink.js';

export interface IngestionOptions {
  readonly sources: readonly IngestionSource[];
  readonly sink?: IngestionSink;
}

interface IngestionLocals {
  source: TrustedSource;
}

type IngestionHandler = RequestHandler<ParamsDictionary, unknown, unknown, Query, IngestionLocals>;

export function createIngestionRouter({ sources, sink }: IngestionOptions): Router {
  const router = Router();
  const authenticateSource = createSourceAuthenticator(sources);

  const authenticate: IngestionHandler = (request, response, next) => {
    response.set('Cache-Control', 'no-store');
    const authorization = request.headersDistinct.authorization;
    const source = authorization?.length === 1 ? authenticateSource(authorization[0]) : undefined;

    if (!source) {
      response.set('WWW-Authenticate', 'Basic realm="honeypot-ingestion", charset="UTF-8"');
      response.status(401).json({ error: 'unauthorized' });
      return;
    }

    response.locals.source = source;
    next();
  };

  const requireJson: IngestionHandler = (request, response, next) => {
    if (!request.is('application/json')) {
      response.status(415).json({ error: 'unsupported_media_type' });
      return;
    }
    next();
  };

  if (!sink) {
    router.post('/events', authenticate, (_request, response) => {
      response.status(503).json({ error: 'ingestion_unavailable' });
    });
  } else {
    const ingest: IngestionHandler = async (request, response) => {
      if (Array.isArray(request.body) && request.body.length > INGESTION_LIMITS.batchRecords) {
        response.status(413).json({ error: 'batch_too_large' });
        return;
      }

      const batch = batchSchema.safeParse(request.body);
      if (!batch.success) {
        response.status(400).json({ error: 'invalid_batch' });
        return;
      }

      const { id: sourceId, type: sourceType } = response.locals.source;
      const receivedAt = new Date().toISOString();
      let accepted = 0;
      const rejected: Array<{ index: number; code: RejectionCode }> = [];
      const failed: Array<{ index: number; code: 'sink_unavailable' }> = [];

      for (const [index, record] of batch.data.entries()) {
        const result = recordSchema.safeParse(record);
        if (!result.success) {
          const issue = result.error.issues[0];
          const code = issue?.message === 'event_too_large' || issue?.message === 'invalid_json'
            ? issue.message
            : 'invalid_record';
          rejected.push({ index, code });
          continue;
        }

        try {
          await sink.accept({ sourceId, sourceType, receivedAt, rawEvent: result.data.raw_event });
          accepted += 1;
        } catch {
          failed.push({ index, code: 'sink_unavailable' });
        }
      }

      response.status(failed.length > 0 ? 503 : 200).json({ accepted, rejected, failed });
    };

    router.post('/events', authenticate, requireJson, express.json({
      limit: INGESTION_LIMITS.requestBytes,
      inflate: false,
      strict: true,
      verify(_request, _response, buffer, encoding) {
        if (encoding !== 'utf-8') {
          throw Object.assign(new Error('Unsupported JSON charset'), { type: 'charset.unsupported' });
        }
        if (!isUtf8(buffer)) {
          throw new Error('Invalid UTF-8 JSON body');
        }
      },
    }), ingest);
  }

  // Body parser errors may contain the original request. Only return fixed error codes.
  const handleError: ErrorRequestHandler = (error: unknown, _request, response, _next) => {
    if (response.headersSent) {
      response.end();
      return;
    }

    const type = typeof error === 'object' && error !== null && 'type' in error ? error.type : undefined;
    switch (type) {
      case 'entity.too.large':
        response.status(413).json({ error: 'request_too_large' });
        break;
      case 'encoding.unsupported':
      case 'charset.unsupported':
        response.status(415).json({ error: 'unsupported_media_type' });
        break;
      case 'entity.parse.failed':
      case 'entity.verify.failed':
      case 'request.aborted':
      case 'request.size.invalid':
        response.status(400).json({ error: 'invalid_json_body' });
        break;
      default:
        response.status(500).json({ error: 'internal_error' });
    }
  };
  router.use(handleError);

  return router;
}
