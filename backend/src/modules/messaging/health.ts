import { createServer } from 'node:http';

export function createWorkerHealth(getStatus: () => string, databaseReady: () => Promise<boolean>, analysisStatus?: () => string) {
  return createServer(async (request, response) => {
    response.setHeader('content-type', 'application/json');
    if (request.url === '/health') { response.end(JSON.stringify({ status: 'alive' })); return; }
    if (request.url === '/analysis' && analysisStatus) { response.end(JSON.stringify({ analysis: analysisStatus() })); return; }
    if (request.url !== '/ready') { response.statusCode = 404; response.end(); return; }
    const database = await databaseReady().catch(() => false);
    const worker = getStatus();
    const ready = database && worker === 'ready';
    response.statusCode = ready ? 200 : 503;
    response.end(JSON.stringify({ status: ready ? 'ready' : 'unavailable', database: database ? 'ready' : 'unavailable', worker }));
  });
}
