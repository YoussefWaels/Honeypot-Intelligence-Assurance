import { useState, type ReactNode } from 'react';
import { useEvent, useEvents } from '@/api/queries';
import type { EventSummary } from '@/api/types';
import { Captured, None, visibleText } from '@/components/captured';
import { DataTable, Pagination, useCursor, type Column } from '@/components/data-table';
import { FilterBar, HoneypotFilter, PeriodFilter, SourceIpFilter, TestActivityFilter } from '@/components/filters';
import { Facts, PageHeader } from '@/components/page';
import { EmptyState, QueryView } from '@/components/states';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Sheet } from '@/components/ui/sheet';
import { periodStart, type Period } from '@/lib/time';

export function EventsPage(): ReactNode {
  const [period, setPeriod] = useState<Period>('7d'), [instanceId, setInstance] = useState(''), [sourceIp, setSourceIp] = useState(''), [includeTestActivity, setTest] = useState(false), [open, setOpen] = useState<string | null>(null);
  const filters = { from: periodStart(period), instanceId, sourceIp, includeTestActivity }, pages = useCursor(JSON.stringify(filters));
  const query = useEvents({ ...filters, limit: 25, cursor: pages.cursor });
  const columns: Column<EventSummary>[] = [
    { header: 'Time', cell: (event) => <Time value={event.time} /> },
    { header: 'Honeypot', cell: (event) => <span className="whitespace-nowrap">{event.instanceId}</span> },
    { header: 'Source IP', cell: (event) => <Captured value={event.sourceIp} className="whitespace-nowrap tabular-nums" /> },
    { header: 'Category', cell: (event) => <span className="whitespace-nowrap">{event.category}</span> },
    { header: 'Service', cell: (event) => <Captured value={event.service} />, className: 'max-w-32' },
    { header: 'Message', cell: (event) => <div className="flex items-center gap-2">{event.testActivity && <TestLabel />}<div className="min-w-0"><Captured value={event.message} truncate /></div></div>, className: 'w-full min-w-56 max-w-0' },
    { header: 'Details', cell: (event) => <Button variant="outline" size="sm" aria-haspopup="dialog" aria-label={`View details of the event at ${event.time}`} onClick={() => { setOpen(event.eventId); }}>View</Button> },
  ];
  return <><PageHeader title="Events" subtitle="Activity recorded by the honeypots, newest first"><FilterBar><PeriodFilter value={period} onChange={setPeriod} /><HoneypotFilter value={instanceId} onChange={setInstance} /><SourceIpFilter value={sourceIp} onChange={setSourceIp} /><TestActivityFilter value={includeTestActivity} onChange={setTest} /></FilterBar></PageHeader>
    <Card aria-busy={query.isPlaceholderData}><QueryView query={query}>{({ items, nextCursor }) => items.length ? <><DataTable label="Events" columns={columns} rows={items} rowKey={(event) => event.eventId} /><Pagination pages={pages} nextCursor={nextCursor} busy={query.isPlaceholderData} /></>
      : <EmptyState title="No events match">Choose a longer period or remove a filter.</EmptyState>}</QueryView></Card>
    {open && <Sheet title="Event details" onClose={() => { setOpen(null); }}><EventDetails id={open} /></Sheet>}</>;
}
export const TestLabel = (): ReactNode => <span className="shrink-0 rounded border border-input px-1.5 py-0.5 text-xs text-subtle">Test</span>;

const address = (ip: string | null, port: number | null): ReactNode => ip === null && port === null ? <None /> : <>{ip === null ? 'Unknown address' : <Captured value={ip} />}{port !== null && `, port ${port}`}</>;
function EventDetails({ id }: { id: string }): ReactNode {
  return <QueryView query={useEvent(id)}>{(event) => <><Facts items={[
    ['Occurred', <Time value={event.occurredAt} both />], ['Received', <Time value={event.receivedAt} both />], ['Honeypot', `${event.instanceId} (${event.honeypotType})`],
    ['Category', event.category], ['Event type', <Captured value={event.eventType} />], ['Service', <Captured value={event.service} />],
    ['Source', address(event.sourceIp, event.sourcePort)], ['Destination', address(event.destinationIp, event.destinationPort)], ['Session', <Captured value={event.sessionId} />],
    ['Test activity', event.testActivity ? 'Yes, from a known test' : 'No'], ['Message', <Captured value={event.message} />]]} />
    <h3 className="mt-5 mb-2 text-sm font-semibold">Recorded attributes</h3><p className="mb-2 text-xs text-muted-foreground">As the honeypot recorded them, shown as plain text. Values that look like passwords are masked.</p>
    <pre tabIndex={0} className="max-h-96 overflow-auto rounded-md border bg-background p-3 font-mono text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">{visibleText(JSON.stringify(event.attributes, null, 2) ?? 'Not recorded')}</pre></>}</QueryView>;
}
