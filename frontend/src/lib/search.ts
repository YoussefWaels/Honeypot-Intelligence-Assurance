import { useMemo } from 'react';
import { useLocation, useNavigate, type LinkProps } from 'react-router';
import type { Query } from '@/api/client';
import { isPeriod, periodStart, type Period, type Zone } from './time';

export type EventPeriod = Period | 'custom';
/** Filters whose values came from an event. They stay out of the address. */
const CAPTURED = ['sourceIp', 'eventType', 'service'] as const;
type CapturedName = (typeof CAPTURED)[number];
/** For the events and alerts pages. Alerts have no event type, service, order, view or relation; events have no severity or rule. */
export interface EventSearch extends Record<CapturedName, string> {
  period: EventPeriod;
  from?: string;
  to?: string;
  instanceId: string;
  severity: string;
  rule: string;
  includeTestActivity: boolean;
  order: 'newest' | 'oldest';
  view: 'list' | 'timeline';
  related?: { eventId: string; by: 'source' | 'session' };
}
export const DEFAULT_SEARCH: EventSearch = {
  period: '7d',
  instanceId: '',
  severity: '',
  rule: '',
  includeTestActivity: false,
  order: 'newest',
  view: 'list',
  sourceIp: '',
  eventType: '',
  service: '',
};

/**
 * The browser keeps this with the history entry, so it survives a reload and Back without being in the address.
 * It does not follow a link into a new tab; the address then only says which filters are missing.
 */
interface EntryState {
  captured?: Partial<Record<CapturedName, string>>;
  cursors?: string[];
}

export const SEVERITIES = ['high', 'medium', 'low'];
export const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const time = (value: string | null): string | undefined =>
  value && Date.parse(value) >= 0 ? new Date(value).toISOString() : undefined;

type SearchPage = '/events' | '/alerts' | '/sources';
export const eventsLink = (changes: Partial<EventSearch>, eventId?: string): Pick<LinkProps, 'to' | 'state'> =>
  searchLink('/events', changes, eventId);
export const alertsLink = (changes: Partial<EventSearch>): Pick<LinkProps, 'to' | 'state'> =>
  searchLink('/alerts', changes);
/** The summary of one source IP. */
export const sourceLink = (
  changes: Partial<EventSearch> & Pick<EventSearch, 'sourceIp'>,
): Pick<LinkProps, 'to' | 'state'> => searchLink('/sources', changes);
function searchLink(
  pathname: SearchPage,
  changes: Partial<EventSearch>,
  eventId?: string,
): { to: { pathname: string; search: string }; state: EntryState } {
  const search = { ...DEFAULT_SEARCH, ...changes },
    address = new URLSearchParams(),
    captured = CAPTURED.filter((name) => search[name]);
  if (search.period !== DEFAULT_SEARCH.period) address.set('period', search.period);
  if (search.period === 'custom') {
    if (search.from) address.set('from', search.from);
    if (search.to) address.set('to', search.to);
  }
  if (search.instanceId) address.set('honeypot', search.instanceId);
  if (search.severity) address.set('severity', search.severity);
  if (search.rule) address.set('rule', search.rule);
  if (search.includeTestActivity) address.set('test', '1');
  if (search.order !== DEFAULT_SEARCH.order) address.set('order', search.order);
  if (search.view !== DEFAULT_SEARCH.view) address.set('view', search.view);
  if (search.related) {
    address.set('relatedTo', search.related.eventId);
    address.set('relation', search.related.by);
  }
  if (captured.length) address.set('with', captured.join(' '));
  if (eventId) address.set('event', eventId);
  return {
    to: { pathname, search: address.toString() },
    state: { captured: Object.fromEntries(captured.map((name) => [name, search[name]])) },
  };
}

export function readSearch(
  address: URLSearchParams,
  state: unknown,
): { search: EventSearch; missing: CapturedName[]; cursors: string[]; eventId: string | null } {
  const entry = (state ?? {}) as EntryState,
    applied = (address.get('with') ?? '').split(' '),
    from = time(address.get('from')),
    to = time(address.get('to')),
    named = address.get('period');
  const custom = named === 'custom' && (from !== undefined || to !== undefined) && !(from && to && from >= to),
    relatedTo = address.get('relatedTo') ?? '',
    by = address.get('relation');
  const captured = Object.fromEntries(
    CAPTURED.map((name) => [
      name,
      applied.includes(name) && typeof entry.captured?.[name] === 'string' ? entry.captured[name] : '',
    ]),
  ) as Record<CapturedName, string>;
  const eventId = address.get('event');
  return {
    search: {
      ...DEFAULT_SEARCH,
      ...captured,
      period: custom ? 'custom' : isPeriod(named) ? named : DEFAULT_SEARCH.period,
      ...(custom && { from, to }),
      instanceId: address.get('honeypot') ?? '',
      severity: SEVERITIES.find((severity) => severity === address.get('severity')) ?? '',
      rule: /^[a-z_]{1,64}$/.exec(address.get('rule') ?? '')?.[0] ?? '',
      includeTestActivity: address.get('test') === '1',
      order: address.get('order') === 'oldest' ? 'oldest' : 'newest',
      view: address.get('view') === 'timeline' ? 'timeline' : 'list',
      ...(UUID.test(relatedTo) && (by === 'source' || by === 'session') && { related: { eventId: relatedTo, by } }),
    },
    missing: CAPTURED.filter((name) => applied.includes(name) && !captured[name]),
    cursors: Array.isArray(entry.cursors) ? entry.cursors.filter((cursor) => typeof cursor === 'string') : [],
    eventId: eventId && UUID.test(eventId) ? eventId : null,
  };
}
/** Days start at midnight in the chosen time zone. */
export const searchRange = ({ period, from, to }: EventSearch, zone: Zone): { from?: string; to?: string } =>
  period === 'custom' ? { from, to } : { from: periodStart(period, Date.now(), zone) };
export function toQuery(search: EventSearch, zone: Zone): Query {
  return {
    ...searchRange(search, zone),
    instanceId: search.instanceId,
    sourceIp: search.sourceIp,
    eventType: search.eventType,
    service: search.service,
    includeTestActivity: search.includeTestActivity,
    order: search.order,
    relatedTo: search.related?.eventId,
    relation: search.related?.by,
  };
}

/** What the alerts API accepts. */
export const toAlertQuery = (search: EventSearch, zone: Zone): Query => ({
  ...searchRange(search, zone),
  instanceId: search.instanceId,
  sourceIp: search.sourceIp,
  severity: search.severity,
  rule: search.rule,
  includeTestActivity: search.includeTestActivity,
});

export function useEventSearch(page: SearchPage = '/events') {
  const location = useLocation(),
    navigate = useNavigate(),
    entry = useMemo(() => readSearch(new URLSearchParams(location.search), location.state), [location]);
  const { search, cursors, eventId } = entry;
  const go = (next: Partial<EventSearch>, event: string | null, pages: string[], replace = false): void => {
    const { to, state } = searchLink(page, next, event ?? undefined);
    void navigate(to, { replace, state: { ...state, cursors: pages } });
  };
  return {
    ...entry,
    /** A changed filter starts again at the first page. */
    change: (changes: Partial<EventSearch>) => {
      go({ ...search, ...changes }, null, []);
    },
    clear: () => {
      go({ view: search.view, order: search.order }, null, []);
    },
    open: (id: string | null) => {
      go(search, id, cursors, true);
    },
    pages: {
      cursor: cursors.at(-1),
      page: cursors.length + 1,
      next: (cursor: string) => {
        go(search, null, [...cursors, cursor]);
      },
      previous: () => {
        go(search, null, cursors.slice(0, -1));
      },
    },
    eventId,
  };
}
