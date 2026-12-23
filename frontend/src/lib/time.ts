export type Zone = 'local' | 'utc';
export const PERIODS = { '24h': 'Last 24 hours', '7d': 'Last 7 days', '30d': 'Last 30 days', all: 'All time' } as const;
export type Period = keyof typeof PERIODS;
export const isPeriod = (value: unknown): value is Period => typeof value === 'string' && Object.hasOwn(PERIODS, value);

const HOUR = 3_600_000,
  DAY = 24 * HOUR;
/** The start of a day in the chosen time zone, a number of days before the one that contains `now`. Days can have 23 or 25 hours. */
export function dayStart(daysBefore: number, zone: Zone, now = Date.now()): Date {
  const date = new Date(now);
  return zone === 'utc'
    ? new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate() - daysBefore))
    : new Date(date.getFullYear(), date.getMonth(), date.getDate() - daysBefore);
}
/** Starts on a whole hour or day of the chosen time zone, so the first bar of a chart covers a complete period. */
export function periodStart(period: Period, now = Date.now(), zone: Zone = 'utc'): string | undefined {
  if (period === 'all') return undefined;
  if (period === '24h') {
    const hour = new Date(now);
    if (zone === 'utc') hour.setUTCMinutes(0, 0, 0);
    else hour.setMinutes(0, 0, 0);
    return new Date(hour.getTime() - 23 * HOUR).toISOString();
  }
  return dayStart(period === '7d' ? 6 : 29, zone, now).toISOString();
}
/** The name that the server groups hours and days by. */
export const zoneName = (zone: Zone): string =>
  zone === 'utc' ? 'UTC' : Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';

export function formatTime(iso: string, zone: Zone): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return 'Unknown time';
  return (
    new Intl.DateTimeFormat('en-GB', {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
      ...(zone === 'utc' && { timeZone: 'UTC' }),
    }).format(date) + (zone === 'utc' ? ' UTC' : '')
  );
}
const plural = (count: number, unit: string): string => `${count} ${unit}${count === 1 ? '' : 's'} ago`;
export function relativeTime(iso: string, now = Date.now()): string {
  const elapsed = now - Date.parse(iso);
  if (elapsed < 60_000) return 'just now';
  if (elapsed < HOUR) return plural(Math.floor(elapsed / 60_000), 'minute');
  return elapsed < DAY ? plural(Math.floor(elapsed / HOUR), 'hour') : plural(Math.floor(elapsed / DAY), 'day');
}

const zoned = (iso: string, zone: Zone, options: Intl.DateTimeFormatOptions): string =>
  new Intl.DateTimeFormat('en-GB', { ...options, ...(zone === 'utc' && { timeZone: 'UTC' }) }).format(new Date(iso));
export const formatClock = (iso: string, zone: Zone): string =>
  zoned(iso, zone, { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
export const formatDay = (iso: string, zone: Zone, full = true): string =>
  zoned(iso, zone, { weekday: 'long', day: 'numeric', month: 'long', ...(full && { year: 'numeric' }) }) +
  (full && zone === 'utc' ? ' (UTC)' : '');
export const formatWeekday = (iso: string, zone: Zone): string =>
  zoned(iso, zone, { weekday: 'short', day: 'numeric' });
export const hourOf = (time: number, zone: Zone): number =>
  zone === 'utc' ? new Date(time).getUTCHours() : new Date(time).getHours();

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

export interface Bucket {
  start: string;
  count: number;
  instances?: Record<string, number>;
}
/** Null means that nothing shows whether collection was working. */
export interface Bar {
  start: string;
  count: number | null;
  instances?: Record<string, number>;
}
export const MAX_BARS = 400;
/** The API leaves out periods without a record. They are kept apart from zero. Only the latest MAX_BARS are returned. */
export function fillBuckets(
  points: Bucket[],
  unit: 'hour' | 'day',
  from: string | null,
  now = Date.now(),
  zone: Zone = 'utc',
): Bar[] {
  const found = new Map(points.map((point) => [Date.parse(point.start), point])),
    known = [...found.keys()];
  const floor = (time: number): number =>
    unit === 'day' ? dayStart(0, zone, time).getTime() : Date.parse(periodStart('24h', time, zone)!) + 23 * HOUR;
  const last = Math.max(floor(now), ...known),
    first = from ? floor(Date.parse(from)) : Math.min(...known, floor(now)),
    filled: Bar[] = [];
  for (
    let time = last;
    time >= first && filled.length < MAX_BARS;
    time = unit === 'day' ? dayStart(1, zone, time).getTime() : time - HOUR
  ) {
    const point = found.get(time);
    filled.push({
      start: new Date(time).toISOString(),
      count: point?.count ?? null,
      ...(point?.instances && { instances: point.instances }),
    });
  }
  return filled.reverse();
}
export function formatBucket(start: string, unit: 'hour' | 'day', zone: Zone, long = false): string {
  return zoned(
    start,
    zone,
    unit === 'day'
      ? { weekday: long ? 'long' : 'short', ...(long && { day: 'numeric', month: 'long' }) }
      : {
          ...(long && { weekday: 'short', day: 'numeric', month: 'short' }),
          hour: '2-digit',
          minute: '2-digit',
          hourCycle: 'h23',
        },
  );
}
/** Short, for lists: the year is left out unless it is another one. */
export function formatShort(iso: string, zone: Zone, now = Date.now()): string {
  const other = zoned(iso, zone, { year: 'numeric' }) !== zoned(new Date(now).toISOString(), zone, { year: 'numeric' });
  return (
    zoned(iso, zone, { weekday: 'short', day: 'numeric', month: 'short', ...(other && { year: 'numeric' }) }) +
    ', ' +
    zoned(iso, zone, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })
  );
}
/** How long something took. */
export function formatDuration(ms: number): string {
  if (ms < 1000) return 'less than a second';
  const seconds = Math.round(ms / 1000),
    minutes = Math.floor(seconds / 60);
  if (seconds < 60) return units(seconds, 'second');
  return minutes < 60 ? `${minutes} min ${seconds % 60} s` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

export const units = (count: number, unit: string): string =>
  `${count.toLocaleString()} ${unit}${count === 1 ? '' : 's'}`;
/** Always in seconds, as the rule stores it, with whole minutes or hours beside it. */
export function formatWindow(seconds: number): string {
  const larger =
    seconds >= 3600 && seconds % 3600 === 0
      ? units(seconds / 3600, 'hour')
      : seconds >= 60 && seconds % 60 === 0
        ? units(seconds / 60, 'minute')
        : '';
  return larger ? `${units(seconds, 'second')} (${larger})` : units(seconds, 'second');
}
