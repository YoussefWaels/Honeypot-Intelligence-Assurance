import { Info } from 'lucide-react';
import { useEffect, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { errorMessage, api } from '@/api/client';
import { useEvent, useEventFilters, useEvents, useHoneypotName, useHoneypots } from '@/api/queries';
import type { EventDetails, EventSummary } from '@/api/types';
import { Captured, None, visibleText } from '@/components/captured';
import { DataTable, Pagination, type Column } from '@/components/data-table';
import { FilterBar, PeriodFilter, SourceIpFilter, TestActivityFilter, TestActivityNotice, TestLabel } from '@/components/filters';
import { Facts, PageHeader } from '@/components/page';
import { EmptyState, QueryView } from '@/components/states';
import { Time, useZone } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Field, Input, Select } from '@/components/ui/field';
import { Sheet } from '@/components/ui/sheet';
import { eventsLink, searchRange, toQuery, useEventSearch, type EventSearch } from '@/lib/search';
import { formatClock, formatDay, fromField, PERIODS, toField } from '@/lib/time';
import { cn } from '@/lib/utils';

const link = 'rounded font-medium text-accent-foreground hover:underline';
type Explorer = ReturnType<typeof useEventSearch>;

export function EventsPage(): ReactNode {
  const explorer = useEventSearch(), { search, change, pages, missing } = explorer, query = useEvents({ ...toQuery(search), limit: 25, cursor: pages.cursor });
  const narrowed = Boolean(search.instanceId || search.sourceIp || search.eventType || search.service || search.related), { from, to } = searchRange(search);
  return <><PageHeader title="Events" subtitle="Activity recorded by the honeypots"><Filters explorer={explorer} /></PageHeader>
    {search.includeTestActivity && <TestActivityNotice />}
    {missing.length > 0 && <Notice><strong className="font-semibold text-foreground">Some filters are not applied.</strong> Values from events are kept out of the address, so they do not follow a link into a new tab. Missing: {missing.map((name) => NAMES[name]).join(', ')}.</Notice>}
    {search.related && <Notice><strong className="font-semibold text-foreground">Related activity: same {search.related.by === 'source' ? 'source IP' : 'session'} as one event.</strong> {search.related.by === 'source' ? 'Several people can share an address, and one person can use several.' : 'A session is one connection to one honeypot.'} This does not prove that the same attacker is responsible.{' '}
      <button type="button" className={link} onClick={() => { explorer.open(search.related!.eventId); }}>Show that event</button></Notice>}
    <Card aria-busy={query.isPlaceholderData}>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <p role="status" className="text-sm text-subtle">{query.data && !query.isError && <><span className="font-semibold text-foreground">{query.data.totalIsMinimum && 'More than '}{query.data.total.toLocaleString()} {query.data.total === 1 ? 'event' : 'events'}</span>{from && <> from <Time value={from} /></>}{to && <> to <Time value={to} /></>}</>}</p>
        <div className="flex flex-wrap items-center gap-3"><Choice label="View" value={search.view} options={{ list: 'List', timeline: 'Timeline' }} onChange={(view) => { change({ view }); }} />
          <Choice label="Order" value={search.order} options={{ newest: 'Newest first', oldest: 'Oldest first' }} onChange={(order) => { change({ order }); }} /></div></div>
      <QueryView query={query}>{({ items, nextCursor }) => items.length ? <>{search.view === 'timeline' ? <Timeline events={items} onOpen={explorer.open} /> : <EventTable events={items} onOpen={explorer.open} />}
        <Pagination pages={pages} nextCursor={nextCursor} busy={query.isPlaceholderData} /></>
        : <EmptyState title={narrowed || search.period !== 'all' ? 'No events match' : 'No events recorded'}>{narrowed ? 'Remove a filter or choose a longer period.' : search.period !== 'all' ? 'Choose a longer period.' : 'Events appear here when a honeypot records activity.'}{!search.includeTestActivity && ' Test activity is not included.'}</EmptyState>}</QueryView></Card>
    {explorer.eventId && <Sheet title="Event details" onClose={() => { explorer.open(null); }}><EventView key={explorer.eventId} id={explorer.eventId} includeTestActivity={search.includeTestActivity} /></Sheet>}</>;
}

const NAMES = { sourceIp: 'source IP', eventType: 'event type', service: 'service' } as const;
function Notice({ children }: { children: ReactNode }): ReactNode {
  return <div role="status" className="flex items-start gap-3 rounded-card border border-input px-4 py-3 text-sm text-subtle"><Info className="mt-0.5 size-4 shrink-0 text-info" aria-hidden /><p>{children}</p></div>;
}
function Choice<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: Record<T, string>; onChange: (value: T) => void }): ReactNode {
  return <div role="group" aria-label={label} className="flex rounded-md border border-input p-0.5 text-sm">{Object.entries<string>(options).map(([key, text]) => <button key={key} type="button" aria-pressed={key === value} onClick={() => { if (key !== value) onChange(key as T); }}
    className={cn('whitespace-nowrap rounded px-3 py-1 font-medium', key === value ? 'bg-accent text-accent-foreground' : 'text-muted-foreground hover:text-foreground')}>{text}</button>)}</div>;
}

function Filters({ explorer: { search, change, clear, missing } }: { explorer: Explorer }): ReactNode {
  const { data } = useEventFilters(), honeypots = useHoneypots(), name = useHoneypotName(), { zone } = useZone(), [custom, setCustom] = useState(search.period === 'custom');
  useEffect(() => { setCustom(search.period === 'custom'); }, [search.period]);
  const instances = [...new Set([...honeypots.data?.items.map(({ instanceId }) => instanceId) ?? [], ...data?.instances ?? []])];
  const changed = missing.length > 0 || search.period !== '7d' || search.includeTestActivity || Boolean(search.instanceId || search.sourceIp || search.eventType || search.service || search.related);
  return <div className="space-y-3"><FilterBar>
    <PeriodFilter value={custom ? 'custom' : search.period} options={{ ...PERIODS, custom: 'Custom range' }} onChange={(period) => { if (period === 'custom') setCustom(true); else { setCustom(false); change({ period, from: undefined, to: undefined }); } }} />
    <ValueFilter label="Honeypot" all="All honeypots" value={search.instanceId} values={instances} name={name} onChange={(instanceId) => { change({ instanceId }); }} />
    <ValueFilter label="Event type" all="All types" value={search.eventType} values={data?.eventTypes} onChange={(eventType) => { change({ eventType }); }} />
    <ValueFilter label="Service" all="All services" value={search.service} values={data?.services} onChange={(service) => { change({ service }); }} />
    <SourceIpFilter value={search.sourceIp} onChange={(sourceIp) => { change({ sourceIp }); }} />
    <TestActivityFilter value={search.includeTestActivity} onChange={(includeTestActivity) => { change({ includeTestActivity }); }} />
    {changed && <Button variant="ghost" onClick={clear}>Clear all</Button>}</FilterBar>
    {custom && <CustomRange key={`${zone} ${search.from} ${search.to}`} search={search} onApply={(from, to) => { change({ period: 'custom', from, to }); }} />}</div>;
}
/** The current value is always listed, even if no stored event has it. */
function ValueFilter({ label, all, value, values = [], name = visibleText, onChange }: { label: string; all: string; value: string; values?: string[]; name?: (value: string) => string; onChange: (value: string) => void }): ReactNode {
  return <Field label={label} className="w-[calc(50%-0.5rem)] sm:w-48"><Select value={value} onChange={(event) => { onChange(event.target.value); }}><option value="">{all}</option>
    {(value && !values.includes(value) ? [value, ...values] : values).map((item) => <option key={item} value={item}>{name(item)}</option>)}</Select></Field>;
}
function CustomRange({ search, onApply }: { search: EventSearch; onApply: (from?: string, to?: string) => void }): ReactNode {
  const { zone } = useZone(), current = searchRange(search), [from, setFrom] = useState(toField(current.from, zone)), [to, setTo] = useState(toField(current.to, zone)), [error, setError] = useState<string | null>(null);
  const apply = (): void => {
    const start = fromField(from, zone), end = fromField(to, zone);
    if (!start && !end) { setError('Enter a start or an end.'); return; }
    if (start && end && start >= end) { setError('The start must be before the end.'); return; }
    setError(null); onApply(start, end);
  };
  const zoneName = zone === 'utc' ? 'UTC' : 'local time';
  return <form noValidate className="flex flex-wrap items-end gap-x-4 gap-y-3" onSubmit={(event) => { event.preventDefault(); apply(); }}>
    <Field label={`From (${zoneName})`} className="w-56"><Input type="datetime-local" value={from} max="9999-12-31T23:59" onChange={(event) => { setFrom(event.target.value); }} aria-invalid={error !== null} /></Field>
    <Field label={`To (${zoneName})`} className="w-56"><Input type="datetime-local" value={to} max="9999-12-31T23:59" onChange={(event) => { setTo(event.target.value); }} aria-invalid={error !== null} /></Field>
    <Button type="submit" variant="outline">Apply range</Button>{error && <p role="alert" className="w-full text-sm text-danger">{error}</p>}</form>;
}

interface Listing { events: EventSummary[]; onOpen: (id: string) => void }
const ViewButton = ({ event, onOpen }: { event: EventSummary; onOpen: Listing['onOpen'] }): ReactNode => <Button variant="outline" size="sm" aria-haspopup="dialog" aria-label={`View details of the event at ${event.time}`} onClick={() => { onOpen(event.eventId); }}>View</Button>;
function EventTable({ events, onOpen }: Listing): ReactNode {
  const name = useHoneypotName();
  const columns: Column<EventSummary>[] = [
    { header: 'Time', cell: (event) => <Time value={event.time} /> },
    { header: 'Type', cell: (event) => <div className="flex min-w-40 items-center gap-2"><Captured value={event.eventType} />{event.testActivity && <TestLabel />}</div>, className: 'max-w-60' },
    { header: 'Source IP', cell: (event) => <Captured value={event.sourceIp} className="whitespace-nowrap tabular-nums" /> },
    { header: 'Honeypot', cell: (event) => name(event.instanceId), className: 'min-w-36' },
    { header: 'Service', cell: (event) => <Captured value={event.service} />, className: 'max-w-32' },
    { header: 'Message', cell: (event) => <Captured value={event.message} truncate />, className: 'w-full min-w-48 max-w-0' },
    { header: 'Details', cell: (event) => <ViewButton event={event} onOpen={onOpen} /> },
  ];
  return <DataTable label="Events" columns={columns} rows={events} rowKey={(event) => event.eventId} />;
}
/** The events of this page, in the order given, under the day they happened in the chosen time zone. */
function Timeline({ events, onOpen }: Listing): ReactNode {
  const { zone } = useZone(), name = useHoneypotName(), days = Map.groupBy(events, (event) => formatDay(event.time, zone));
  return <div className="space-y-6">{[...days].map(([day, items]) => <section key={day} aria-label={day}><h2 className="mb-3 text-sm font-semibold">{day}</h2>
    <ol className="ml-1 border-l">{items.map((event) => <li key={event.eventId} className="relative flex items-start gap-4 py-2.5 pl-6"><span aria-hidden className="absolute top-4.5 -left-[5px] size-2.5 rounded-full border-2 border-card bg-info" />
      <div className="flex min-w-0 flex-1 flex-col gap-x-4 gap-y-0.5 sm:flex-row"><time dateTime={event.time} className="w-16 shrink-0 text-sm tabular-nums text-subtle">{formatClock(event.time, zone)}</time>
      <div className="min-w-0 flex-1 text-sm max-sm:w-full"><p className="flex flex-wrap items-center gap-2 font-medium"><Captured value={event.eventType} />{event.testActivity && <TestLabel />}</p>
        <dl className="mt-0.5 flex flex-wrap gap-x-5 gap-y-0.5 text-muted-foreground">{([['Honeypot', name(event.instanceId)], ['Source', <Captured value={event.sourceIp} />], ['Service', <Captured value={event.service} />]] as const).map(([term, value]) => <div key={term} className="flex gap-1.5"><dt>{term}</dt><dd className="text-subtle">{value}</dd></div>)}</dl>
        {event.message && <Captured value={event.message} truncate className="mt-0.5 text-muted-foreground" />}</div></div>
      <ViewButton event={event} onOpen={onOpen} /></li>)}</ol></section>)}</div>;
}

const address = (ip: string | null, port: number | null): ReactNode => ip === null && port === null ? <None /> : <>{ip === null ? 'Address not available' : <Captured value={ip} />}{port !== null && `, port ${port}`}</>;
function EventView({ id, includeTestActivity }: { id: string; includeTestActivity: boolean }): ReactNode {
  const name = useHoneypotName();
  return <QueryView query={useEvent(id)}>{(event) => <div className="space-y-6"><Facts items={[
    ['Source time', <Time value={event.occurredAt} both />], ['Received', <Time value={event.receivedAt} both />], ['Honeypot', `${name(event.instanceId)} (${event.instanceId}, ${event.honeypotType})`],
    ['Category', event.category], ['Event type', <Captured value={event.eventType} />], ['Service', <Captured value={event.service} />],
    ['Source', address(event.sourceIp, event.sourcePort)], ['Destination', address(event.destinationIp, event.destinationPort)], ['Session', <Captured value={event.sessionId} />],
    ['Test activity', event.testActivity ? 'Yes, from a known test' : 'No'], ['Message', <Captured value={event.message} />]]} />
    <RelatedLinks event={event} includeTestActivity={includeTestActivity || event.testActivity} />
    <section><h3 className="mb-2 text-sm font-semibold">Recorded attributes</h3><p className="mb-2 text-xs text-muted-foreground">Shown as plain text. Values that look like passwords are masked.</p><Text>{JSON.stringify(event.attributes, null, 2) ?? 'Not available'}</Text></section>
    <RawEvent id={id} /></div>}</QueryView>;
}
const Text = ({ children }: { children: string }): ReactNode => <pre tabIndex={0} className="max-h-96 overflow-auto rounded-md border bg-background p-3 font-mono text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">{visibleText(children)}</pre>;

function RelatedLinks({ event, includeTestActivity }: { event: EventDetails; includeTestActivity: boolean }): ReactNode {
  const related = (by: 'source' | 'session') => eventsLink({ period: 'all', view: 'timeline', order: 'oldest', includeTestActivity, related: { eventId: event.eventId, by } });
  return <section><h3 className="mb-2 text-sm font-semibold">Related alerts</h3>
    {event.alerts.length ? <ul className="space-y-1 text-sm">{event.alerts.map((alert) => <li key={alert.alertId}><Link to={{ pathname: '/alerts', search: new URLSearchParams({ period: 'all', ...alert.includesTestActivity && { test: '1' }, alert: alert.alertId }).toString() }} className={link}>{alert.rule.title}</Link> <span className="text-muted-foreground">detected <Time value={alert.detectedAt} /></span></li>)}</ul>
      : <p className="text-sm text-muted-foreground">No alert uses this event.</p>}
    <h3 className="mt-6 mb-2 text-sm font-semibold">Related activity</h3>
    {event.sourceIp || event.sessionId ? <><ul className="space-y-1 text-sm">{event.sourceIp && <li><Link {...related('source')} className={link}>Events from the same source IP</Link></li>}{event.sessionId && <li><Link {...related('session')} className={link}>Events in the same session</Link></li>}</ul>
      <p className="mt-2 text-xs text-muted-foreground">Related does not mean the same attacker. Addresses can be shared or change.</p></> : <p className="text-sm text-muted-foreground">Not available: this event has no source IP or session.</p>}</section>;
}

/** Loaded only on request, and only once, because the server logs each view. It is forgotten when hidden or closed. */
function RawEvent({ id }: { id: string }): ReactNode {
  const [state, setState] = useState<{ text?: string; error?: string; busy?: boolean }>({});
  const shown = state.text !== undefined;
  const toggle = async (): Promise<void> => {
    if (state.busy) return;
    if (shown) { setState({}); return; }
    setState({ busy: true });
    try { setState({ text: (await api.rawEvent(id)).rawEvent }); } catch (error) { setState({ error: errorMessage(error) }); }
  };
  return <section><h3 className="mb-2 text-sm font-semibold">Original raw event</h3>
    <p className="mb-3 rounded-md border border-warning/60 p-3 text-sm text-subtle">The original text is not masked. It can contain captured user names and passwords. Each view is logged.</p>
    {state.error && <p role="alert" className="mb-3 text-sm text-danger">{state.error}</p>}
    <Button variant="outline" aria-expanded={shown} aria-disabled={state.busy} onClick={() => { void toggle(); }}>{state.busy ? 'Loading' : shown ? 'Hide raw event' : 'Show raw event'}</Button>
    {shown && <div className="mt-3"><Text>{state.text!}</Text></div>}</section>;
}
