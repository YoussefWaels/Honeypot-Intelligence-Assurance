import type { ReactNode } from 'react';
import { Link, useParams } from 'react-router';
import { useHoneypot, useHoneypots, useLatestReport } from '@/api/queries';
import { ApiError } from '@/api/client';
import type { Honeypot } from '@/api/types';
import { DataTable, type Column } from '@/components/data-table';
import { Facts, PageHeader } from '@/components/page';
import { counts, ReportView } from '@/components/report';
import { EmptyState, LoadingState, QueryView } from '@/components/states';
import { honeypotHealth, StatusBadge } from '@/components/status';
import { Time } from '@/components/time';
import { Card, CardTitle } from '@/components/ui/card';

const TYPES: Readonly<Record<string, string>> = { cowrie: 'Cowrie', opencanary: 'OpenCanary' };
const link = 'rounded font-medium text-accent-foreground hover:underline';
const services = ({ expectedServices }: Honeypot): string => expectedServices.map(({ name, protocol, port }) => `${name} (${protocol} ${port})`).join(', ') || 'None';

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

function LatestReport({ instanceId }: { instanceId: string }): ReactNode {
  return <Card><div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1"><CardTitle>Latest assessment</CardTitle><Link to={{ pathname: '/assurance', search: new URLSearchParams({ honeypot: instanceId }).toString() }} className="rounded text-sm text-accent-foreground hover:underline">Open in assurance</Link></div><QueryView query={useLatestReport(instanceId)}>{({ report }) => report ? <ReportView report={report} />
    : <EmptyState title="No completed assessment">The status stays unknown until an assessment is completed.</EmptyState>}</QueryView></Card>;
}
