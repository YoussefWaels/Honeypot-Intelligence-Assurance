import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { useAlerts, useDetectionSettings, useHoneypotName } from '@/api/queries';
import type { Alert } from '@/api/types';
import { Captured } from '@/components/captured';
import { DataTable, Pagination, type Column } from '@/components/data-table';
import { FilterBar, HoneypotFilter, MissingFilters, SourceIpFilter, TestActivityFilter, TestActivityNotice, TestLabel, useRangeFilter } from '@/components/filters';
import { PageHeader } from '@/components/page';
import { EmptyState, QueryView } from '@/components/states';
import { StatusDot } from '@/components/status';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Field, Select } from '@/components/ui/field';
import { searchRange, SEVERITIES, toAlertQuery, useEventSearch } from '@/lib/search';
import { formatWindow } from '@/lib/time';

const link = 'rounded font-medium text-accent-foreground hover:underline';
export const severity = (value: string): string => value.charAt(0).toUpperCase() + value.slice(1);

export function AlertsPage(): ReactNode {
  const { search, change, clear, pages, missing } = useEventSearch('/alerts'), query = useAlerts({ ...toAlertQuery(search), limit: 25, cursor: pages.cursor }), name = useHoneypotName();
  const { period, range } = useRangeFilter({ search, change }), { from, to } = searchRange(search);
  const narrowed = missing.length > 0 || search.period !== '7d' || search.includeTestActivity || Boolean(search.instanceId || search.sourceIp || search.severity);
  const columns: Column<Alert>[] = [
    { header: 'Alert', cell: (alert) => <div className="flex min-w-48 items-center gap-3"><StatusDot tone="warning" /><Link to={`/alerts/${encodeURIComponent(alert.alertId)}`} className={link}>{alert.rule.title}</Link>{alert.includesTestActivity && <TestLabel />}</div>, className: 'w-full' },
    { header: 'Severity', cell: (alert) => severity(alert.severity) },
    { header: 'Source IP', cell: (alert) => <Captured value={alert.sourceIp} className="whitespace-nowrap tabular-nums" /> },
    { header: 'Honeypot', cell: (alert) => <span className="whitespace-nowrap">{name(alert.instanceId)}</span> },
    { header: 'Detected', cell: (alert) => <Time value={alert.detectedAt} /> },
  ];
  return <><PageHeader title="Alerts" subtitle={<>Suspicious patterns found in the events, latest first. <Link to="/alerts/settings" className={link}>Detection settings</Link></>}><div className="space-y-3"><FilterBar>{period}
      <Field label="Severity" className="w-[calc(50%-0.5rem)] sm:w-40"><Select value={search.severity} onChange={(event) => { change({ severity: event.target.value }); }}><option value="">All severities</option>{SEVERITIES.map((value) => <option key={value} value={value}>{severity(value)}</option>)}</Select></Field>
      <HoneypotFilter value={search.instanceId} onChange={(instanceId) => { change({ instanceId }); }} /><SourceIpFilter value={search.sourceIp} onChange={(sourceIp) => { change({ sourceIp }); }} />
      <TestActivityFilter value={search.includeTestActivity} onChange={(includeTestActivity) => { change({ includeTestActivity }); }} />{narrowed && <Button variant="ghost" onClick={clear}>Clear all</Button>}</FilterBar>{range}</div></PageHeader>
    {search.includeTestActivity && <TestActivityNotice />}<MissingFilters missing={missing} />
    <Card aria-busy={query.isPlaceholderData}>
      <p role="status" className="mb-3 text-sm text-subtle">{query.data && !query.isError && <><span className="font-semibold text-foreground">{query.data.total.toLocaleString()} {query.data.total === 1 ? 'alert' : 'alerts'}</span>{from && <> from <Time value={from} /></>}{to && <> to <Time value={to} /></>}</>}</p>
      <QueryView query={query}>{({ items, nextCursor }) => items.length ? <><DataTable label="Alerts" columns={columns} rows={items} rowKey={(alert) => alert.alertId} /><Pagination pages={pages} nextCursor={nextCursor} busy={query.isPlaceholderData} /></> : <NoAlerts filtered={Boolean(search.instanceId || search.sourceIp || search.severity)} limited={search.period !== 'all'} />}</QueryView></Card></>;
}
function NoAlerts({ filtered, limited }: { filtered: boolean; limited: boolean }): ReactNode {
  const { data, isError } = useDetectionSettings();
  return <EmptyState title={filtered || limited ? 'No alerts match' : 'No alerts yet'}>{filtered ? 'Remove a filter or choose a longer period. ' : limited && 'Choose a longer period to see older alerts. '}
    {data && !isError ? data.enabled ? <>An alert is raised when one source IP fails to log in to one Cowrie honeypot {data.threshold} times within {formatWindow(data.windowSeconds)}. </> : <>Detection is switched off, so no alerts are raised. </> : 'An alert is raised when one source IP repeatedly fails to log in to one Cowrie honeypot. '}
    Other events, and this project&rsquo;s own tests, do not raise alerts.</EmptyState>;
}
