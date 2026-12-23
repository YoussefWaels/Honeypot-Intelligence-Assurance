import { isUtf8 } from 'node:buffer';
import express, { Router, type ErrorRequestHandler, type RequestHandler } from 'express';
import { type ParamsDictionary, type Query } from 'express-serve-static-core';
import { createSourceAuthenticator, type IngestionSource, type TrustedSource } from './sources.js';
import { batchSchema, INGESTION_LIMITS, recordSchema, type RejectionCode } from './validation.js';
import { type IngestionSink } from './sink.js';

export interface IngestionOptions {
  readonly sources: readonly IngestionSource[];
  readonly sink?: IngestionSink;
  /** Override for controlled tests; production uses the fixed laboratory deadline. */
  readonly deadlineMs?: number;
}

interface IngestionLocals {
  source: TrustedSource;
  batch: { controller: AbortController; started: boolean; deadlineAt: number };
}

type IngestionHandler = RequestHandler<ParamsDictionary, unknown, unknown, Query, IngestionLocals>;

export function createIngestionRouter({
  sources,
  sink,
  deadlineMs = INGESTION_LIMITS.requestDeadlineMs,
}: IngestionOptions): Router {
  const router = Router();
  const authenticateSource = createSourceAuthenticator(sources);
  let activeRequests = 0;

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
    const admit: IngestionHandler = (_request, response, next) => {
      if (activeRequests >= INGESTION_LIMITS.concurrentRequests) {
        response.status(503).json({ error: 'ingestion_busy' });
        return;
      }
      activeRequests += 1;
      const batch = { controller: new AbortController(), started: false, deadlineAt: performance.now() + deadlineMs };
      response.locals.batch = batch;
      let released = false;
      const timer = setTimeout(() => {
        batch.controller.abort();
        if (!batch.started && !response.headersSent) response.status(503).json({ error: 'ingestion_timeout' });
      }, deadlineMs);
      const release = (): void => {
        if (released) return;
        released = true;
        clearTimeout(timer);
        activeRequests -= 1;
      };
      response.once('finish', release);
      response.once('close', () => {
        if (!response.writableFinished) batch.controller.abort();
        release();
      });
      next();
    };

    const ingest: IngestionHandler = async (request, response) => {
      const { controller, deadlineAt } = response.locals.batch;
      response.locals.batch.started = true;
      if (controller.signal.aborted || response.writableEnded) return;

      const batch = batchSchema.safeParse(request.body);
      if (!batch.success) {
        response.status(400).json({ error: 'invalid_batch' });
        return;
      }

      const { id: sourceId, type: sourceType } = response.locals.source;
      const receivedAt = new Date().toISOString();
      const rejected: Array<{ index: number; code: RejectionCode }> = [];
      const valid: Array<{ index: number; rawEvent: string; logOffset?: number }> = [];
      const confirmed = new Set<number>();

      for (const [index, record] of batch.data.entries()) {
        const result = recordSchema.safeParse(record);
        if (!result.success) {
          const issue = result.error.issues[0];
          const code =
            issue?.message === 'event_too_large' || issue?.message === 'invalid_json'
              ? issue.message
              : 'invalid_record';
          rejected.push({ index, code });
          continue;
        }

        valid.push({
          index,
          rawEvent: result.data.raw_event,
          ...(result.data.log_offset !== undefined && { logOffset: result.data.log_offset }),
        });
      }

      let cursor = 0;
      if (performance.now() >= deadlineAt) controller.abort();
      const worker = async (): Promise<void> => {
        while (!controller.signal.aborted && cursor < valid.length) {
          if (performance.now() >= deadlineAt) {
            controller.abort();
            break;
          }
          const record = valid[cursor++]!;
          try {
            const { index, ...event } = record;
            await sink.accept({ sourceId, sourceType, receivedAt, ...event });
            confirmed.add(index);
          } catch {
            // Unconfirmed records are reported as retryable below.
          }
        }
      };
      const workers = Promise.all(
        Array.from({ length: Math.min(INGESTION_LIMITS.concurrentPublishes, valid.length) }, worker),
      );
      const aborted = new Promise<void>((resolve) => {
        if (controller.signal.aborted) resolve();
        else controller.signal.addEventListener('abort', () => resolve(), { once: true });
      });
      await Promise.race([workers, aborted]);
      if (performance.now() >= deadlineAt) controller.abort();
      if (response.destroyed || response.writableEnded) return;
      const failed = valid
        .filter((record) => !confirmed.has(record.index))
        .map((record) => ({ index: record.index, code: 'sink_unavailable' as const }));
      response
        .status(failed.length > 0 || controller.signal.aborted ? 503 : 200)
        .json({ accepted: confirmed.size, rejected, failed });
    };

    router.post(
      '/events',
      authenticate,
      requireJson,
      admit,
      express.json({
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
      }),
      ingest,
    );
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
