export type Zone = 'local' | 'utc';
export const PERIODS = { '24h': 'Last 24 hours', '7d': 'Last 7 days', '30d': 'Last 30 days', all: 'All time' } as const;
export type Period = keyof typeof PERIODS;
export const isPeriod = (value: unknown): value is Period => typeof value === 'string' && Object.hasOwn(PERIODS, value);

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

const zoned = (iso: string, zone: Zone, options: Intl.DateTimeFormatOptions): string => new Intl.DateTimeFormat('en-GB', { ...options, ...zone === 'utc' && { timeZone: 'UTC' } }).format(new Date(iso));
export const formatClock = (iso: string, zone: Zone): string => zoned(iso, zone, { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
export const formatDay = (iso: string, zone: Zone): string => zoned(iso, zone, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' }) + (zone === 'utc' ? ' (UTC)' : '');

/** For a date and time field, which has no zone of its own. */
export function toField(iso: string | undefined, zone: Zone): string {
  if (!iso) return '';
  const date = new Date(iso);
  return new Date(date.getTime() - (zone === 'utc' ? 0 : date.getTimezoneOffset() * 60_000)).toISOString().slice(0, 16);
}
export function fromField(value: string, zone: Zone): string | undefined {
  const time = Date.parse(zone === 'utc' ? `${value}Z` : value);
  return value && time >= 0 ? new Date(time).toISOString() : undefined;
}

export interface Bucket { start: string; count: number }
/** Null means that nothing shows whether collection was working. */
export interface Bar { start: string; count: number | null }
export const MAX_BARS = 400;
/** The API leaves out periods without a record. They are kept apart from zero. Only the latest MAX_BARS are returned. */
export function fillBuckets(points: Bucket[], unit: 'hour' | 'day', from: string | null, now = Date.now()): Bar[] {
  const step = unit === 'hour' ? HOUR : DAY, floor = (time: number): number => Math.floor(time / step) * step;
  const counts = new Map(points.map((point) => [Date.parse(point.start), point.count]));
  const last = Math.max(floor(now), ...counts.keys()), first = from ? floor(Date.parse(from)) : Math.min(...counts.keys(), floor(now));
  const filled: Bar[] = [];
  for (let time = Math.max(first, last - (MAX_BARS - 1) * step); time <= last; time += step) filled.push({ start: new Date(time).toISOString(), count: counts.get(time) ?? null });
  return filled;
}
/** Days are UTC days, so they are always labelled in UTC. */
export function formatBucket(start: string, unit: 'hour' | 'day', zone: Zone, long = false): string {
  return new Intl.DateTimeFormat('en-GB', unit === 'day' ? { month: 'short', day: 'numeric', ...long && { year: 'numeric' }, timeZone: 'UTC' }
    : { ...long && { month: 'short', day: 'numeric' }, hour: '2-digit', minute: '2-digit', hourCycle: 'h23', ...zone === 'utc' && { timeZone: 'UTC' } }).format(new Date(start))
    + (long && (unit === 'day' || zone === 'utc') ? ' UTC' : '');
}

const units = (count: number, unit: string): string => `${count.toLocaleString()} ${unit}${count === 1 ? '' : 's'}`;
/** Always in seconds, as the rule stores it, with whole minutes or hours beside it. */
export function formatWindow(seconds: number): string {
  const larger = seconds >= 3600 && seconds % 3600 === 0 ? units(seconds / 3600, 'hour') : seconds >= 60 && seconds % 60 === 0 ? units(seconds / 60, 'minute') : '';
  return larger ? `${units(seconds, 'second')} (${larger})` : units(seconds, 'second');
}
