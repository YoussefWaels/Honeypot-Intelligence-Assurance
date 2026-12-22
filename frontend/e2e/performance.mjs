// Measures common requests against the isolated server. SRS target: 95% within 3 seconds.
const url = process.env.HIA_TEST_URL, expected = JSON.parse(process.env.HIA_TEST_EXPECTED), ROUNDS = 20, TARGET_MS = 3000;
const signedIn = await fetch(`${url}/api/v1/auth/sign-in`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: process.env.HIA_TEST_USER, password: process.env.HIA_TEST_PASSWORD }) });
if (!signedIn.ok) throw new Error('Sign-in failed');
const cookie = signedIn.headers.getSetCookie()[0].split(';')[0];
const get = async (path) => { const response = await fetch(`${url}/api/v1${path}`, { headers: { cookie } }); if (!response.ok) throw new Error(`${path}: ${response.status}`); return response.json(); };
const day = (offset) => new Date(Math.floor(Date.now() / 86_400_000) * 86_400_000 - offset * 86_400_000).toISOString();

const first = await get('/events?limit=25'), event = (await get('/events?service=ssh&limit=1&to=' + day(1))).items[0].eventId, page2 = `/events?limit=25&cursor=${first.nextCursor}`;
const requests = { 'Overview, all time': '/overview', 'Overview, 7 days': `/overview?from=${day(6)}`, 'Overview, all time with tests': '/overview?includeTestActivity=true', 'Events, first page': '/events?limit=25', 'Events, second page': page2,
  'Events, oldest first': '/events?limit=25&order=oldest', 'Search, source IP': '/events?limit=25&sourceIp=198.18.0.5', 'Search, all filters': `/events?limit=25&from=${day(20)}&sourceIp=198.18.0.5&instanceId=cowrie-lab&service=ssh&eventType=cowrie.login.failed`,
  'Related, same session': `/events?limit=25&relatedTo=${event}&relation=session`, 'Related, same source IP': `/events?limit=25&relatedTo=${event}&relation=source`, 'Filter values': '/event-filters', 'Event details': `/events/${event}` };
const totals = [(await get('/overview')).totals.events, first.total, (await get('/events?limit=1&includeTestActivity=true')).total];
if (String(totals) !== String([expected.all, expected.all, expected.allWithTests])) throw new Error(`Totals ${totals} differ from the database`);
console.log(`${expected.all} events; totals match the database`);

const at = (times, share) => times.toSorted((a, b) => a - b)[Math.ceil(times.length * share) - 1];
const every = [], timed = async (path) => { const start = performance.now(); await get(path); return performance.now() - start; };
for (const [name, path] of Object.entries(requests)) {
  const times = [];
  for (let n = 0; n < ROUNDS; n++) times.push(await timed(path));
  every.push(...times);
  console.log(`${name.padEnd(32)} median ${at(times, 0.5).toFixed(0).padStart(5)} ms   95% ${at(times, 0.95).toFixed(0).padStart(5)} ms   max ${Math.max(...times).toFixed(0).padStart(5)} ms`);
}
const together = (await Promise.all(Array.from({ length: 4 }, async (_, user) => { const times = []; for (let n = 0; n < 8; n++) times.push(await timed(Object.values(requests)[(user * 3 + n) % Object.keys(requests).length])); return times; }))).flat();
console.log(`${'Mixed, 4 at the same time'.padEnd(32)} median ${at(together, 0.5).toFixed(0).padStart(5)} ms   95% ${at(together, 0.95).toFixed(0).padStart(5)} ms   max ${Math.max(...together).toFixed(0).padStart(5)} ms`);
const share = [...every, ...together].filter((time) => time <= TARGET_MS).length / (every.length + together.length) * 100;
console.log(`${share.toFixed(1)}% of ${every.length + together.length} requests within 3 seconds; target 95%`);
process.exitCode = share >= 95 ? 0 : 1;
