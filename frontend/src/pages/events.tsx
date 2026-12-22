import type { ReactNode } from 'react';
import { useEventFilters, useEvents, useHoneypotName, useHoneypots } from '@/api/queries';
import type { EventSummary } from '@/api/types';
import { Captured, visibleText } from '@/components/captured';
import { DataTable, Pagination, type Column } from '@/components/data-table';
import { EventSheet, Timeline, ViewButton, type Listing } from '@/components/event-details';
import { Choice, FilterBar, MissingFilters, Notice, SourceIpFilter, TestActivityFilter, TestActivityNotice, TestLabel, useRangeFilter } from '@/components/filters';
import { PageHeader } from '@/components/page';
import { EmptyState, QueryView } from '@/components/states';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Field, Select } from '@/components/ui/field';
import { searchRange, toQuery, useEventSearch } from '@/lib/search';

const link = 'rounded font-medium text-accent-foreground hover:underline';
type Explorer = ReturnType<typeof useEventSearch>;

export function EventsPage(): ReactNode {
  const explorer = useEventSearch(), { search, change, pages, missing } = explorer, query = useEvents({ ...toQuery(search), limit: 25, cursor: pages.cursor });
  const narrowed = Boolean(search.instanceId || search.sourceIp || search.eventType || search.service || search.related), { from, to } = searchRange(search);
  return <><PageHeader title="Events" subtitle="Activity recorded by the honeypots"><Filters explorer={explorer} /></PageHeader>
    {search.includeTestActivity && <TestActivityNotice />}
    <MissingFilters missing={missing} />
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
    {explorer.eventId && <EventSheet id={explorer.eventId} includeTestActivity={search.includeTestActivity} onClose={() => { explorer.open(null); }} />}</>;
}

function Filters({ explorer: { search, change, clear, missing } }: { explorer: Explorer }): ReactNode {
  const { data } = useEventFilters(), honeypots = useHoneypots(), name = useHoneypotName(), { period, range } = useRangeFilter({ search, change });
  const instances = [...new Set([...honeypots.data?.items.map(({ instanceId }) => instanceId) ?? [], ...data?.instances ?? []])];
  const changed = missing.length > 0 || search.period !== '7d' || search.includeTestActivity || Boolean(search.instanceId || search.sourceIp || search.eventType || search.service || search.related);
  return <div className="space-y-3"><FilterBar>
    {period}
    <ValueFilter label="Honeypot" all="All honeypots" value={search.instanceId} values={instances} name={name} onChange={(instanceId) => { change({ instanceId }); }} />
    <ValueFilter label="Event type" all="All types" value={search.eventType} values={data?.eventTypes} onChange={(eventType) => { change({ eventType }); }} />
    <ValueFilter label="Service" all="All services" value={search.service} values={data?.services} onChange={(service) => { change({ service }); }} />
    <SourceIpFilter value={search.sourceIp} onChange={(sourceIp) => { change({ sourceIp }); }} />
    <TestActivityFilter value={search.includeTestActivity} onChange={(includeTestActivity) => { change({ includeTestActivity }); }} />
    {changed && <Button variant="ghost" onClick={clear}>Clear all</Button>}</FilterBar>
    {range}</div>;
}
/** The current value is always listed, even if no stored event has it. */
function ValueFilter({ label, all, value, values = [], name = visibleText, onChange }: { label: string; all: string; value: string; values?: string[]; name?: (value: string) => string; onChange: (value: string) => void }): ReactNode {
  return <Field label={label} className="w-[calc(50%-0.5rem)] sm:w-48"><Select value={value} onChange={(event) => { onChange(event.target.value); }}><option value="">{all}</option>
    {(value && !values.includes(value) ? [value, ...values] : values).map((item) => <option key={item} value={item}>{name(item)}</option>)}</Select></Field>;
}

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
