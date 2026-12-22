import { ChevronRight } from 'lucide-react';
import type { ReactNode } from 'react';
import { Link, useParams } from 'react-router';
import { useHoneypot, useHoneypots, useLatestReport } from '@/api/queries';
import { ApiError } from '@/api/client';
import type { Check, Honeypot, Report, StatusCounts } from '@/api/types';
import { visibleText } from '@/components/captured';
import { DataTable, type Column } from '@/components/data-table';
import { Facts, PageHeader } from '@/components/page';
import { EmptyState, LoadingState, QueryView } from '@/components/states';
import { assessmentStatus, checkStatus, honeypotHealth, StatusBadge } from '@/components/status';
import { Time } from '@/components/time';
import { Card, CardTitle } from '@/components/ui/card';

const TYPES: Readonly<Record<string, string>> = { cowrie: 'Cowrie', opencanary: 'OpenCanary' };
const link = 'rounded font-medium text-accent-foreground hover:underline';
const services = ({ expectedServices }: Honeypot): string => expectedServices.map(({ name, protocol, port }) => `${name} (${protocol} ${port})`).join(', ') || 'None';
export const counts = (value: StatusCounts): string => (['Passed', 'Warning', 'Failed', 'Not Assessed'] as const).filter((status) => value[status]).map((status) => `${value[status]} ${status === 'Not Assessed' ? 'not assessed' : status.toLowerCase()}`).join(', ') || 'No checks';

export function HoneypotsPage(): ReactNode {
  const columns: Column<Honeypot>[] = [
    { header: 'Name', cell: (honeypot) => <Link className={link} to={`/honeypots/${encodeURIComponent(honeypot.instanceId)}`}>{honeypot.name}</Link>, className: 'min-w-44' },
    { header: 'Status', cell: (honeypot) => <StatusBadge {...honeypotHealth(honeypot)} /> },
    { header: 'Type', cell: (honeypot) => TYPES[honeypot.honeypotType] ?? honeypot.honeypotType },
    { header: 'Expected services', cell: services, className: 'min-w-44' },
    { header: 'Latest checks', cell: ({ latestAssessment }) => latestAssessment ? counts(latestAssessment.counts) : 'None', className: 'min-w-36' },
    { header: 'Last assessed', cell: ({ statusAsOf }) => statusAsOf ? <Time value={statusAsOf} /> : 'Never' },
  ];
  return <><PageHeader title="Honeypots" subtitle="Status comes from the latest assessment and is unknown after 24 hours" />
    <Card><QueryView query={useHoneypots()}>{({ items }) => items.length ? <DataTable label="Honeypots" columns={columns} rows={items} rowKey={(honeypot) => honeypot.instanceId} /> : <EmptyState title="No honeypots registered" />}</QueryView></Card></>;
}

export function HoneypotPage(): ReactNode {
  const { instanceId = '' } = useParams(), query = useHoneypot(instanceId);
  if (query.error instanceof ApiError && query.error.status === 404) return <><PageHeader title="Honeypot not found" subtitle="No honeypot has this address." /><Link to="/honeypots" className={link}>All honeypots</Link></>;
  // The title is only known once the honeypot is loaded, so the header is mounted with it.
  if (!query.data || query.isError) return <><PageHeader key="waiting" title="Honeypot" /><Card>{query.isError ? <QueryView query={query}>{() => null}</QueryView> : <LoadingState />}</Card></>;
  const honeypot = query.data, health = honeypotHealth(honeypot);
  return <><nav aria-label="Breadcrumb"><Link to="/honeypots" className="rounded text-sm text-accent-foreground hover:underline">All honeypots</Link></nav>
    <PageHeader key="loaded" title={honeypot.name} subtitle={<div className="mt-3 flex flex-wrap items-center gap-3"><StatusBadge {...health} /><span>{health.detail}</span></div>} />
    <Card><CardTitle className="mb-2">Details</CardTitle><Facts items={[
      ['Instance ID', honeypot.instanceId], ['Type', TYPES[honeypot.honeypotType] ?? honeypot.honeypotType], ['Expected services', services(honeypot)],
      ['Address', honeypot.connection.host], ['Network', honeypot.connection.network ?? 'Not available'],
      ['Management', honeypot.managementMode === 'managed' ? 'Managed by this project' : 'External'], ['Event source', honeypot.sourceId], ['Last assessed', honeypot.statusAsOf ? <Time value={honeypot.statusAsOf} both /> : 'Never']]} /></Card>
    <LatestReport instanceId={honeypot.instanceId} /></>;
}

const CATEGORIES: Readonly<Record<string, string>> = { health: 'Health', configuration: 'Configuration', pipeline: 'Event pipeline' };
function LatestReport({ instanceId }: { instanceId: string }): ReactNode {
  return <Card><CardTitle className="mb-3">Latest assessment</CardTitle><QueryView query={useLatestReport(instanceId)}>{({ report }) => report ? <ReportView report={report} />
    : <EmptyState title="No completed assessment">The status stays unknown until an assessment is completed.</EmptyState>}</QueryView></Card>;
}
function ReportView({ report }: { report: Report }): ReactNode {
  const order = Object.keys(CATEGORIES), rank = ([category]: [string, Check[]]): number => order.includes(category) ? order.indexOf(category) : order.length;
  const groups = [...Map.groupBy(report.checks, (check) => check.category)].sort((a, b) => rank(a) - rank(b));
  return <><div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm"><StatusBadge {...assessmentStatus(report)} /><span className="text-subtle">{counts(report.counts)}</span><span className="text-muted-foreground">Completed <Time value={report.completedAt} /></span></div>
    {report.notes.length > 0 && <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-subtle">{report.notes.map((note) => <li key={note}>{visibleText(note)}</li>)}</ul>}
    {groups.map(([category, checks]) => <section key={category} className="mt-6"><h3 className="mb-1 text-sm font-semibold text-subtle">{CATEGORIES[category] ?? category}</h3><ul className="divide-y border-y">{checks.map((check) => <CheckRow key={check.checkId} check={check} />)}</ul></section>)}</>;
}
const evidenceValue = (value: Check['evidence'][string]): string => Array.isArray(value) ? value.join(', ') || 'None' : value === null ? 'Not available' : value === true ? 'Yes' : value === false ? 'No' : typeof value === 'object' ? JSON.stringify(value) : String(value);
const evidenceName = (key: string): string => { const words = key.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase(); return words.charAt(0).toUpperCase() + words.slice(1); };
function CheckRow({ check }: { check: Check }): ReactNode {
  // The findings are already listed above the evidence.
  const evidence = Object.entries(check.evidence).filter(([key]) => key !== 'findings');
  return <li><details className="group"><summary className="flex cursor-pointer flex-wrap items-center gap-x-3 gap-y-1 rounded py-3 text-sm">
    <ChevronRight className="size-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-90" aria-hidden />
    <span className="min-w-0 flex-1 basis-56"><span className="font-medium">{check.title}</span><span className="block text-muted-foreground">{check.explanation}</span></span><StatusBadge {...checkStatus(check.status)} /></summary>
    <div className="space-y-3 pb-4 pl-7 text-sm">{check.findings.length > 0 && <ul className="list-disc space-y-1 pl-5">{check.findings.map((finding) => <li key={finding} className="[overflow-wrap:anywhere]">{visibleText(finding)}</li>)}</ul>}
      {check.recommendation && <p><span className="font-medium">Recommendation: </span>{visibleText(check.recommendation)}</p>}
      {evidence.length > 0 && <div className="rounded-md border bg-background px-3"><Facts items={evidence.map(([key, value]) => [evidenceName(key), visibleText(evidenceValue(value))])} /></div>}</div></details></li>;
}
