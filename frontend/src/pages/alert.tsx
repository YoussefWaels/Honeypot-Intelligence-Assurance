import type { ReactNode } from 'react';
import { Link, useParams, useSearchParams } from 'react-router';
import { ApiError } from '@/api/client';
import { useAlert, useCorrelations, useDetectionSettings, useHoneypotName } from '@/api/queries';
import type { AlertDetails, Correlation } from '@/api/types';
import { Captured } from '@/components/captured';
import { DataTable } from '@/components/data-table';
import { EventSheet, Timeline, ViewButton } from '@/components/event-details';
import { TestLabel } from '@/components/filters';
import { Facts, PageHeader } from '@/components/page';
import { EmptyState, LoadingState, QueryView } from '@/components/states';
import { StatusDot } from '@/components/status';
import { Time } from '@/components/time';
import { Card, CardTitle } from '@/components/ui/card';
import { eventsLink, UUID } from '@/lib/search';
import { formatWindow } from '@/lib/time';
import { severity } from './alerts';

const link = 'rounded font-medium text-accent-foreground hover:underline';
const Back = (): ReactNode => <nav aria-label="Breadcrumb"><Link to="/alerts" className="rounded text-sm text-accent-foreground hover:underline">All alerts</Link></nav>;

export function AlertPage(): ReactNode {
  const { alertId = '' } = useParams(), [address, setAddress] = useSearchParams(), query = useAlert(alertId), named = address.get('event') ?? '';
  if (query.error instanceof ApiError && [400, 404].includes(query.error.status)) return <><Back /><PageHeader key="missing" title="Alert not found" subtitle="No alert has this address." /></>;
  if (!query.data || query.isError) return <><Back /><PageHeader key="waiting" title="Alert" /><Card>{query.isError ? <QueryView query={query}>{() => null}</QueryView> : <LoadingState />}</Card></>;
  const alert = query.data, open = (eventId: string | null): void => { setAddress(eventId ? { event: eventId } : {}, { replace: true }); };
  return <><Back />
    <PageHeader key="loaded" title={alert.rule.title} subtitle={<div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1"><span className="flex items-center gap-2"><StatusDot tone="warning" />{severity(alert.severity)} severity</span><span>Detected <Time value={alert.detectedAt} /></span>{alert.includesTestActivity && <TestLabel />}</div>} />
    <div className="grid gap-4 lg:grid-cols-2"><Observed alert={alert} /><Meaning /></div>
    <Rule alert={alert} />
    <Card><CardTitle>Evidence</CardTitle><p className="mt-1 mb-4 text-sm text-muted-foreground">The {alert.evidence.length} events that raised this alert, oldest first. Later failures of the same burst belong to this alert but are not listed here.</p>
      {alert.evidence.length ? <Timeline events={alert.evidence} onOpen={open} /> : <EmptyState title="Evidence not available" />}
      {alert.evidence[0] && <p className="mt-4 text-sm"><Link {...eventsLink({ period: 'all', view: 'timeline', order: 'oldest', includeTestActivity: alert.includesTestActivity, related: { eventId: alert.evidence[0].eventId, by: 'source' } })} className={link}>All events from this source IP</Link></p>}</Card>
    <Related alert={alert} onOpen={open} />
    {UUID.test(named) && <EventSheet id={named} includeTestActivity={alert.includesTestActivity} onClose={() => { open(null); }} />}</>;
}
/** Only what the events show. */
function Observed({ alert }: { alert: AlertDetails }): ReactNode {
  const name = useHoneypotName();
  return <Card><CardTitle className="mb-2">What was observed</CardTitle><p className="text-sm">{alert.rule.threshold} failed logins from one source IP on one honeypot within {formatWindow(alert.rule.windowSeconds)}.</p>
    <Facts items={[['Source IP', <Captured value={alert.sourceIp} />], ['Honeypot', <Link to={`/honeypots/${encodeURIComponent(alert.instanceId)}`} className={link}>{name(alert.instanceId)}</Link>],
      ['First event', <Time value={alert.observedFrom} both />], ['Last event', <Time value={alert.observedTo} both />], ['Test activity', alert.includesTestActivity ? 'May be included' : 'Not included']]} /></Card>;
}
/** Only interpretation, worded as possibilities. */
function Meaning(): ReactNode {
  return <Card><CardTitle className="mb-2">What this may mean</CardTitle><div className="space-y-3 text-sm text-subtle"><p>Many failed logins in a short time often come from automated password guessing. This is an interpretation, not something the events prove.</p>
    <p>Other causes are possible, such as a wrongly configured program or a person trying old passwords.</p>
    <p>This alert does not show:</p><ul className="list-disc space-y-1 pl-5"><li>who was responsible, because an address can be shared, hidden behind a proxy or change owner;</li><li>whether a login later succeeded. Check the other events from this source IP.</li></ul></div></Card>;
}
function Rule({ alert: { rule } }: { alert: AlertDetails }): ReactNode {
  const { data, isError } = useDetectionSettings(), same = data?.threshold === rule.threshold && data.windowSeconds === rule.windowSeconds && data.enabled;
  return <Card><CardTitle className="mb-2">Rule and settings used</CardTitle><p className="text-sm text-subtle">{rule.explanation}</p>
    <Facts items={[['Rule', rule.title], ['Threshold', `${rule.threshold} failed logins`], ['Time window', formatWindow(rule.windowSeconds)], ['Settings revision', rule.revisionId]]} />
    <p className="mt-2 text-sm text-muted-foreground">These are the settings at the time of the alert.{data && !isError && (same ? ' They are still in use.' : data.enabled ? ` The rule now uses ${data.threshold} failed logins within ${formatWindow(data.windowSeconds)}.` : ' The rule is now switched off.')} <Link to="/alerts/settings" className={link}>Detection settings</Link></p></Card>;
}

const SHOWN = 10;
function Related({ alert, onOpen }: { alert: AlertDetails; onOpen: (id: string) => void }): ReactNode {
  const query = useCorrelations(alert.alertId, alert.includesTestActivity);
  return <Card><CardTitle>Related activity on other honeypots</CardTitle>
    <p className="mt-1 mb-4 text-sm text-muted-foreground">Events from the same source IP, from one hour before to one hour after the alert&rsquo;s events. Related does not mean the same person or attacker: an address can be shared or change.</p>
    <QueryView query={query}>{({ items }) => items.length ? <div className="space-y-6">{items.map((group) => <Group key={group.from} group={group} instanceId={alert.instanceId} onOpen={onOpen} />)}</div>
      : <EmptyState title="No related activity found">No other honeypot recorded events from this source IP in that time.{!alert.includesTestActivity && ' Test activity is not included.'}</EmptyState>}</QueryView></Card>;
}
function Group({ group, instanceId, onOpen }: { group: Correlation; instanceId: string; onOpen: (id: string) => void }): ReactNode {
  const name = useHoneypotName(), others = group.evidence.filter((event) => event.instanceId !== instanceId), shown = others.slice(0, SHOWN);
  return <section><h3 className="mb-2 text-sm font-medium">{group.eventCount.toLocaleString()} related events on {group.instances.map((instance) => name(instance.instanceId)).join(' and ')}</h3><p className="mb-2 text-sm text-subtle">From <Time value={group.from} /> to <Time value={group.to} /></p>
    {shown.length > 0 && <DataTable label="Events on other honeypots" rows={shown} rowKey={(event) => event.publicationId} columns={[{ header: 'Time', cell: (event) => <Time value={event.time} /> }, { header: 'Honeypot', cell: (event) => name(event.instanceId), className: 'min-w-36' }, { header: 'Category', cell: (event) => event.category, className: 'w-full' },
      { header: 'Service', cell: (event) => <Captured value={event.protocol} /> }, { header: 'Details', cell: (event) => <ViewButton event={{ eventId: event.publicationId, time: event.time }} onOpen={onOpen} /> }]} />}
    {(others.length > shown.length || group.evidenceTruncated) && <p className="mt-2 text-sm text-muted-foreground">Only the first events are listed. Use &ldquo;All events from this source IP&rdquo; above to see the rest.</p>}</section>;
}
