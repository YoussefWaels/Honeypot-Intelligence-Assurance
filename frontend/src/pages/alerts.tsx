import { useState, type ReactNode } from 'react';
import { useAlerts } from '@/api/queries';
import type { Alert } from '@/api/types';
import { Captured } from '@/components/captured';
import { DataTable, Pagination, useCursor, type Column } from '@/components/data-table';
import { FilterBar, HoneypotFilter, PeriodFilter, SourceIpFilter, TestActivityFilter } from '@/components/filters';
import { Facts, PageHeader } from '@/components/page';
import { EmptyState, QueryView } from '@/components/states';
import { StatusDot } from '@/components/status';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Sheet } from '@/components/ui/sheet';
import { periodStart, type Period } from '@/lib/time';
import { TestLabel } from './events';

const severity = (value: string): string => value.charAt(0).toUpperCase() + value.slice(1);
export function AlertsPage(): ReactNode {
  const [period, setPeriod] = useState<Period>('7d'), [instanceId, setInstance] = useState(''), [sourceIp, setSourceIp] = useState(''), [includeTestActivity, setTest] = useState(false), [open, setOpen] = useState<Alert | null>(null);
  const filters = { from: periodStart(period), instanceId, sourceIp, includeTestActivity }, pages = useCursor(JSON.stringify(filters));
  const query = useAlerts({ ...filters, limit: 25, cursor: pages.cursor });
  const columns: Column<Alert>[] = [
    { header: 'Alert', cell: (alert) => <div className="flex min-w-48 items-center gap-3"><StatusDot tone="warning" /><span className="font-medium">{alert.rule.title}</span>{alert.includesTestActivity && <TestLabel />}</div>, className: 'w-full' },
    { header: 'Severity', cell: (alert) => severity(alert.severity) },
    { header: 'Source IP', cell: (alert) => <Captured value={alert.sourceIp} className="whitespace-nowrap tabular-nums" /> },
    { header: 'Honeypot', cell: (alert) => <span className="whitespace-nowrap">{alert.instanceId}</span> },
    { header: 'Detected', cell: (alert) => <Time value={alert.detectedAt} /> },
    { header: 'Details', cell: (alert) => <Button variant="outline" size="sm" aria-haspopup="dialog" aria-label={`View details of ${alert.rule.title} at ${alert.detectedAt}`} onClick={() => { setOpen(alert); }}>View</Button> },
  ];
  return <><PageHeader title="Alerts" subtitle="Suspicious patterns found in the events, latest first"><FilterBar><PeriodFilter value={period} onChange={setPeriod} /><HoneypotFilter value={instanceId} onChange={setInstance} /><SourceIpFilter value={sourceIp} onChange={setSourceIp} /><TestActivityFilter value={includeTestActivity} onChange={setTest} /></FilterBar></PageHeader>
    <Card aria-busy={query.isPlaceholderData}><QueryView query={query}>{({ items, nextCursor }) => items.length ? <><DataTable label="Alerts" columns={columns} rows={items} rowKey={(alert) => alert.alertId} /><Pagination pages={pages} nextCursor={nextCursor} busy={query.isPlaceholderData} /></>
      : <EmptyState title="No alerts match">An alert appears when activity matches a detection rule. Choose a longer period or remove a filter to see more.</EmptyState>}</QueryView></Card>
    {open && <Sheet title="Alert details" onClose={() => { setOpen(null); }}><Facts items={[
      ['Alert', open.rule.title], ['Description', <Captured value={open.description} />], ['Severity', severity(open.severity)], ['Source IP', <Captured value={open.sourceIp} />], ['Honeypot', `${open.instanceId} (${open.honeypotType})`],
      ['Detected', <Time value={open.detectedAt} both />], ['First activity', <Time value={open.observedFrom} both />], ['Last activity', <Time value={open.observedTo} both />],
      ['Rule', `${open.rule.threshold} or more events within ${open.rule.windowSeconds} seconds`], ['Test activity', open.includesTestActivity ? 'Includes activity from a known test' : 'No']]} /></Sheet>}</>;
}
