import { useState, type ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import { useAlert, useAlerts } from '@/api/queries';
import type { Alert } from '@/api/types';
import { Captured } from '@/components/captured';
import { DataTable, Pagination, useCursor, type Column } from '@/components/data-table';
import { FilterBar, HoneypotFilter, PeriodFilter, SourceIpFilter, TestActivityFilter, TestActivityNotice, TestLabel } from '@/components/filters';
import { Facts, PageHeader } from '@/components/page';
import { EmptyState, QueryView } from '@/components/states';
import { StatusDot } from '@/components/status';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Sheet } from '@/components/ui/sheet';
import { isPeriod, periodStart, type Period } from '@/lib/time';

const severity = (value: string): string => value.charAt(0).toUpperCase() + value.slice(1);
/** The address gives only the starting filters and an alert to open, for links from other pages. */
export function AlertsPage(): ReactNode {
  const [address] = useSearchParams(), named = address.get('period');
  const [period, setPeriod] = useState<Period>(isPeriod(named) ? named : '7d'), [instanceId, setInstance] = useState(''), [sourceIp, setSourceIp] = useState(''), [includeTestActivity, setTest] = useState(address.get('test') === '1'), [open, setOpen] = useState(address.get('alert'));
  const filters = { from: periodStart(period), instanceId, sourceIp, includeTestActivity }, pages = useCursor(JSON.stringify(filters));
  const query = useAlerts({ ...filters, limit: 25, cursor: pages.cursor });
  const columns: Column<Alert>[] = [
    { header: 'Alert', cell: (alert) => <div className="flex min-w-48 items-center gap-3"><StatusDot tone="warning" /><span className="font-medium">{alert.rule.title}</span>{alert.includesTestActivity && <TestLabel />}</div>, className: 'w-full' },
    { header: 'Severity', cell: (alert) => severity(alert.severity) },
    { header: 'Source IP', cell: (alert) => <Captured value={alert.sourceIp} className="whitespace-nowrap tabular-nums" /> },
    { header: 'Honeypot', cell: (alert) => <span className="whitespace-nowrap">{alert.instanceId}</span> },
    { header: 'Detected', cell: (alert) => <Time value={alert.detectedAt} /> },
    { header: 'Details', cell: (alert) => <Button variant="outline" size="sm" aria-haspopup="dialog" aria-label={`View details of ${alert.rule.title} at ${alert.detectedAt}`} onClick={() => { setOpen(alert.alertId); }}>View</Button> },
  ];
  return <><PageHeader title="Alerts" subtitle="Suspicious patterns found in the events, latest first"><FilterBar><PeriodFilter value={period} onChange={setPeriod} /><HoneypotFilter value={instanceId} onChange={setInstance} /><SourceIpFilter value={sourceIp} onChange={setSourceIp} /><TestActivityFilter value={includeTestActivity} onChange={setTest} /></FilterBar></PageHeader>
    {includeTestActivity && <TestActivityNotice />}
    <Card aria-busy={query.isPlaceholderData}><QueryView query={query}>{({ items, nextCursor }) => items.length ? <><DataTable label="Alerts" columns={columns} rows={items} rowKey={(alert) => alert.alertId} /><Pagination pages={pages} nextCursor={nextCursor} busy={query.isPlaceholderData} /></>
      : <EmptyState title="No alerts match">An alert appears when activity matches a detection rule. Choose a longer period or remove a filter to see more.</EmptyState>}</QueryView></Card>
    {open && <Sheet title="Alert details" onClose={() => { setOpen(null); }}><AlertDetails id={open} /></Sheet>}</>;
}
function AlertDetails({ id }: { id: string }): ReactNode {
  return <QueryView query={useAlert(id)}>{(alert) => <Facts items={[
      ['Alert', alert.rule.title], ['Description', <Captured value={alert.description} />], ['Severity', severity(alert.severity)], ['Source IP', <Captured value={alert.sourceIp} />], ['Honeypot', `${alert.instanceId} (${alert.honeypotType})`],
      ['Detected', <Time value={alert.detectedAt} both />], ['First activity', <Time value={alert.observedFrom} both />], ['Last activity', <Time value={alert.observedTo} both />],
      ['Rule', `${alert.rule.threshold} or more events within ${alert.rule.windowSeconds} seconds`], ['Test activity', alert.includesTestActivity ? 'Includes activity from a known test' : 'No']]} />}</QueryView>;
}
