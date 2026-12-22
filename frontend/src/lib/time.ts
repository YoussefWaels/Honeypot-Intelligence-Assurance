export type Zone = 'local' | 'utc';
export type Period = '24h' | '7d' | '30d' | 'all';
export const PERIODS: Readonly<Record<Period, string>> = { '24h': 'Last 24 hours', '7d': 'Last 7 days', '30d': 'Last 30 days', all: 'All time' };

const HOUR = 3_600_000, DAY = 24 * HOUR;
/** Starts on a whole hour or UTC day, so the first bar of a chart covers a complete period. */
export function periodStart(period: Period, now = Date.now()): string | undefined {
  if (period === 'all') return undefined;
  const [step, count] = period === '24h' ? [HOUR, 24] : [DAY, period === '7d' ? 7 : 30];
  return new Date(Math.floor(now / step) * step - (count - 1) * step).toISOString();
}

export function formatTime(iso: string, zone: Zone): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return 'Unknown time';
  return new Intl.DateTimeFormat('en-GB', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
    ...zone === 'utc' && { timeZone: 'UTC' } }).format(date) + (zone === 'utc' ? ' UTC' : '');
}
const plural = (count: number, unit: string): string => `${count} ${unit}${count === 1 ? '' : 's'} ago`;
export function relativeTime(iso: string, now = Date.now()): string {
  const elapsed = now - Date.parse(iso);
  if (elapsed < 60_000) return 'just now';
  if (elapsed < HOUR) return plural(Math.floor(elapsed / 60_000), 'minute');
  return elapsed < DAY ? plural(Math.floor(elapsed / HOUR), 'hour') : plural(Math.floor(elapsed / DAY), 'day');
}

export interface Bucket { start: string; count: number }
export const MAX_BARS = 400;
/** The API leaves out periods without events; a chart needs them as zero. Only the latest MAX_BARS are kept. */
export function fillBuckets(points: Bucket[], unit: 'hour' | 'day', from: string | null, now = Date.now()): Bucket[] {
  const step = unit === 'hour' ? HOUR : DAY, floor = (time: number): number => Math.floor(time / step) * step;
  const counts = new Map(points.map((point) => [Date.parse(point.start), point.count]));
  const last = Math.max(floor(now), ...counts.keys()), first = from ? floor(Date.parse(from)) : Math.min(...counts.keys(), floor(now));
  const filled: Bucket[] = [];
  for (let time = Math.max(first, last - (MAX_BARS - 1) * step); time <= last; time += step) filled.push({ start: new Date(time).toISOString(), count: counts.get(time) ?? 0 });
  return filled;
}
/** Days are UTC days, so they are always labelled in UTC. */
export function formatBucket(start: string, unit: 'hour' | 'day', zone: Zone, long = false): string {
  return new Intl.DateTimeFormat('en-GB', unit === 'day' ? { month: 'short', day: 'numeric', ...long && { year: 'numeric' }, timeZone: 'UTC' }
    : { ...long && { month: 'short', day: 'numeric' }, hour: '2-digit', minute: '2-digit', hourCycle: 'h23', ...zone === 'utc' && { timeZone: 'UTC' } }).format(new Date(start))
    + (long && (unit === 'day' || zone === 'utc') ? ' UTC' : '');
}
