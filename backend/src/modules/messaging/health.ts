import { createServer } from 'node:http';

export function createWorkerHealth(
  getStatus: () => string,
  databaseReady: () => Promise<boolean>,
  analysisStatus?: () => string,
  quarantineCount?: () => Promise<number>,
) {
  return createServer(async (request, response) => {
    response.setHeader('content-type', 'application/json');
    if (request.url === '/health') {
      response.end(JSON.stringify({ status: 'alive' }));
      return;
    }
    const analysisRequest = request.url === '/analysis' && analysisStatus;
    if (request.url !== '/ready' && !analysisRequest) {
      response.statusCode = 404;
      response.end();
      return;
    }
    const [reachable, quarantined] = await Promise.all([
      databaseReady().catch(() => false),
      quarantineCount ? quarantineCount().catch(() => null) : undefined,
    ]);
    // Without a readable quarantine table the worker could not set aside a rejected message.
    const database = reachable && quarantined !== null;
    const worker = getStatus();
    const ready = database && worker === 'ready';
    if (analysisRequest) {
      const own = analysisStatus();
      // Idle analysis is not healthy when no new events can reach it.
      const analysis = own === 'ready' && !ready ? 'waiting' : own;
      response.statusCode = analysis === 'ready' ? 200 : 503;
      response.end(JSON.stringify({ analysis, worker }));
      return;
    }
    response.statusCode = ready ? 200 : 503;
    response.end(
      JSON.stringify({
        status: ready ? 'ready' : 'unavailable',
        database: database ? 'ready' : 'unavailable',
        worker,
        ...(quarantineCount ? { quarantined } : {}),
      }),
    );
  });
}
