import type { ReactNode } from 'react';
import { Link, useParams, useSearchParams } from 'react-router';
import { ApiError } from '@/api/client';
import { useAlert, useAlertSource, useCorrelations, useDetectionSettings, useHoneypotName } from '@/api/queries';
import type { AlertDetails, Correlation, Evidence, SourceActivity } from '@/api/types';
import { Captured } from '@/components/captured';
import { DataTable, type Column } from '@/components/data-table';
import { EventSheet, Service, ViewButton } from '@/components/event-details';
import { TestLabel } from '@/components/filters';
import { HoneypotName, Mark } from '@/components/honeypot';
import { BackLink, BarRow, Bars, PageHeader, PageTitle } from '@/components/page';
import { EmptyState, LoadingState, QueryView } from '@/components/states';
import { SeverityIcon, severityName } from '@/components/status';
import { Time, useZone } from '@/components/time';
import { buttonVariants } from '@/components/ui/button';
import { Card, CardTitle } from '@/components/ui/card';
import { eventTypeName } from '@/lib/event-types';
import { eventsLink, UUID } from '@/lib/search';
import { formatClock, formatDuration, formatWindow, units } from '@/lib/time';
import { burstLength, failures } from './alerts';

const mono = 'font-mono text-[13.5px]';
const Back = (): ReactNode => <BackLink to="/alerts">All alerts</BackLink>;
export function AlertPage(): ReactNode {
  const { alertId = '' } = useParams(), [address, setAddress] = useSearchParams(), query = useAlert(alertId), named = address.get('event') ?? '';
  if (query.error instanceof ApiError && [400, 404].includes(query.error.status)) return <><Back /><PageHeader key="missing" title="Alert not found" subtitle="No alert has this address." /></>;
  if (!query.data || query.isError) return <><Back /><PageHeader key="waiting" title="Alert" /><Card>{query.isError ? <QueryView query={query}>{() => null}</QueryView> : <LoadingState className="h-96" />}</Card></>;
  const alert = query.data, open = (eventId: string | null): void => { setAddress(eventId ? { event: eventId } : {}, { replace: true }); };
  return <><Back /><Banner alert={alert} />
    <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,340px),1fr))] gap-5"><Observed alert={alert} /><Meaning /></div>
    <Rule alert={alert} />
    <div className="flex flex-wrap items-start gap-5"><EvidenceEvents alert={alert} onOpen={open} /><Source alert={alert} /></div>
    <Related alert={alert} onOpen={open} />
    {UUID.test(named) && <EventSheet id={named} includeTestActivity={alert.includesTestActivity} onClose={() => { open(null); }} />}</>;
}
function Banner({ alert }: { alert: AlertDetails }): ReactNode {
  const name = useHoneypotName(), { rule, failedLogins: { count, countIsMinimum } } = alert, more = count - rule.threshold, reached = Date.parse(alert.observedTo) - Date.parse(alert.observedFrom), service = alert.evidence[0]?.service;
  return <section aria-label="Summary" className={`flex flex-wrap items-center justify-between gap-x-10 gap-y-[18px] rounded-[14px] px-7 py-[26px] ${alert.severity === 'high' ? 'bg-[#4a2325]' : 'bg-[#46301d]'}`}>
    <div className="min-w-0 flex-[999_1_420px]"><p className="mb-2.5 flex items-center gap-2 font-semibold"><SeverityIcon value={alert.severity} />{severityName(alert.severity)} severity{alert.includesTestActivity && <TestLabel />}</p>
      <PageTitle title={`${alert.sourceIp} failed to log in ${countIsMinimum ? 'at least ' : ''}${count.toLocaleString()} times in ${formatDuration(burstLength(alert))}`} name={alert.rule.title} />
      <p className="mt-2.5 max-w-[64ch] text-[#d5e2e1]">The rule needs {rule.threshold} failed logins within {formatWindow(rule.windowSeconds)}. This source reached that in {formatDuration(reached)} on {name(alert.instanceId)}, {more > 0 ? `then failed ${countIsMinimum ? 'at least ' : ''}${more.toLocaleString()} more ${more === 1 ? 'time' : 'times'}.` : 'then stopped.'}</p></div>
    <dl className="grid flex-[1_1_240px] grid-cols-[auto_minmax(0,1fr)] gap-x-[18px] gap-y-2 [&>dt]:text-subtle"><dt>Source IP</dt><dd><Captured value={alert.sourceIp} className={mono} /></dd><dt>Honeypot</dt><dd><Link to={`/honeypots/${encodeURIComponent(alert.instanceId)}`} className="rounded hover:underline"><HoneypotName instanceId={alert.instanceId} type={alert.honeypotType} /></Link></dd>
      {service && <><dt>Service</dt><dd><Service value={service} /></dd></>}<dt>Rule used</dt><dd>{rule.threshold} within {units(rule.windowSeconds, 'second')}</dd><dt>First seen</dt><dd><Time value={alert.observedFrom} /></dd><dt>Last seen</dt><dd><Time value={alert.failedLogins.lastAt} /></dd><dt>Detected</dt><dd><Time value={alert.detectedAt} /></dd></dl></section>;
}
/** Only what the events show. */
function Observed({ alert }: { alert: AlertDetails }): ReactNode {
  const name = useHoneypotName(), names = new Set(alert.evidence.flatMap(({ username }) => username === null ? [] : [username])).size;
  return <Card><CardTitle>What was observed</CardTitle><ul className="mt-2.5 grid list-disc gap-1.5 pl-5"><li>{alert.rule.threshold} failed logins from one source IP on one honeypot within {formatWindow(alert.rule.windowSeconds)}.</li>
    <li><span className="inline-block first-letter:uppercase">{failures(alert)}</span> from <Captured value={alert.sourceIp} /> on {name(alert.instanceId)} until no more came for a full time window.</li>
    {names > 0 && <li>{units(names, 'different user name')} in the evidence events.</li>}<li>Known test activity: {alert.includesTestActivity ? 'may be included' : 'not included'}.</li></ul></Card>;
}
/** Only interpretation, worded as possibilities. */
function Meaning(): ReactNode {
  return <Card className="border-dashed border-line-strong bg-transparent"><CardTitle>What this may mean</CardTitle><div className="mt-2.5 grid gap-2"><p>Many failed logins in a short time often come from automated password guessing. Other causes are possible, such as a wrongly configured program or a person trying old passwords.</p>
    <p className="text-text-muted">This is an interpretation, not proof. The alert does not show:</p><ul className="list-disc space-y-1 pl-5 text-text-muted"><li>who was responsible, because an address can be shared, hidden behind a proxy or change owner;</li><li>whether a login later succeeded. Check the other events from this source IP.</li></ul></div></Card>;
}

const ordinal = (n: number): string => `${n}${n % 100 >= 11 && n % 100 <= 13 ? 'th' : ['th', 'st', 'nd', 'rd'][n % 10] ?? 'th'}`;
/** The settings are those that were used for this alert, not the current ones. */
function Rule({ alert }: { alert: AlertDetails }): ReactNode {
  const { rule, failedLogins, observedFrom } = alert, { data, isError } = useDetectionSettings(), { zone } = useZone(), same = data?.threshold === rule.threshold && data.windowSeconds === rule.windowSeconds && data.enabled;
  const start = Date.parse(observedFrom), offsets = failedLogins.offsetsMs.length ? failedLogins.offsetsMs : alert.evidence.map(({ time }) => Date.parse(time) - start), windowMs = rule.windowSeconds * 1000, length = Math.max(burstLength(alert), windowMs) * 1.03, at = (offset: number): number => 100 * offset / length, met = at(offsets[rule.threshold - 1] ?? Date.parse(alert.observedTo) - start), clock = (offset: number): string => formatClock(new Date(start + offset).toISOString(), zone);
  return <Card><CardTitle>How the rule was met</CardTitle><p className="mt-1.5 text-text-muted">Every dot is one failed login. The shaded part is the first {formatWindow(rule.windowSeconds)}.{offsets.length < failedLogins.count && ` Only the first ${offsets.length} are drawn.`}</p>
    <div role="img" aria-label={`${failures(alert)} from ${clock(0)}. The ${ordinal(rule.threshold)} came after ${formatDuration(Date.parse(alert.observedTo) - start)} and raised the alert.`} className="relative mx-2 mt-[18px] h-28 text-sm">
      <span className="absolute inset-y-[26px] left-0 rounded-[6px] bg-selected" style={{ width: `${at(windowMs)}%` }} /><span className="absolute inset-x-0 top-14 border-t border-line-strong" />
      <span className="absolute top-[22px] bottom-[26px] border-l-2 border-dashed border-text" style={{ left: `${met}%` }} /><span className="absolute top-0 font-semibold whitespace-nowrap" style={met > 55 ? { right: `${100 - met}%` } : { left: `${met}%` }}>{ordinal(rule.threshold)} failed login, alert raised</span>
      {offsets.map((offset, index) => <span key={index} title={clock(offset)} className="absolute top-[50px] -ml-1.5 size-3 rounded-full ring-2 ring-panel" style={{ left: `${at(offset)}%`, background: index < rule.threshold ? '#ffdc85' : '#b38422' }} />)}
      <span className="absolute bottom-0 left-0 text-xs text-text-muted">{clock(0)}</span><span className="absolute right-0 bottom-0 text-xs text-text-muted">{clock(length)}</span></div>
    <div className="mt-4 grid gap-1 border-t pt-4 text-sm text-text-muted"><p>{rule.explanation}</p><p>These are the settings at the time of the alert, revision <span className="font-mono text-xs [overflow-wrap:anywhere]">{rule.revisionId}</span>.{data && !isError && (same ? ' They are still in use.' : data.enabled ? ` The rule now uses ${data.threshold} failed logins within ${formatWindow(data.windowSeconds)}.` : ' The rule is now switched off.')} <Link to="/alerts/settings" className="link text-text">Detection rule</Link></p></div></Card>;
}
function EvidenceEvents({ alert, onOpen }: { alert: AlertDetails; onOpen: (id: string) => void }): ReactNode {
  const { zone } = useZone(), later = alert.failedLogins.count - alert.evidence.length, columns: Column<Evidence>[] = [
    { header: 'No.', cell: (_event, index) => <span className="text-text-muted">{index + 1}</span> }, { header: 'Time', cell: (event) => <time dateTime={event.time}>{formatClock(event.time, zone)}</time> },
    { header: 'User name', cell: (event) => <Captured value={event.username} truncate className={mono} />, className: 'max-w-48' }, { header: 'Password', cell: (event) => <Captured value={event.password} className={mono} /> },
    { header: 'Details', hideHeader: true, cell: (event) => <ViewButton event={event} onOpen={onOpen} />, className: 'text-right' }];
  return <Card className="flex-[999_1_480px] overflow-hidden p-0"><CardTitle className="p-5 pb-3">Evidence events</CardTitle>{alert.evidence.length ? <DataTable label="Evidence events" columns={columns} rows={alert.evidence} rowKey={(event) => event.eventId} /> : <div className="px-5"><EmptyState title="Evidence not available" /></div>}
    <p className="border-t px-5 pt-3.5 pb-[18px] text-text-muted">The {alert.evidence.length} events that raised this alert, oldest first.{later > 0 && ` ${alert.failedLogins.countIsMinimum ? 'At least ' : ''}${later.toLocaleString()} later failed logins belong to it too. They are in the list of events from this source IP.`}</p></Card>;
}
/** Everything recorded from this address, whenever it was. */
function Source({ alert }: { alert: AlertDetails }): ReactNode {
  return <Card className="flex-[1_1_290px]"><CardTitle>Related activity</CardTitle><p className="mt-1.5 mb-4 text-sm text-text-muted">Everything recorded from the same source IP. Related does not prove that it is the same attacker.</p>
    <QueryView query={useAlertSource(alert.alertId)} loading="h-48">{(data) => <SourceEvents data={data} alert={alert} />}</QueryView>
    <Link {...eventsLink({ period: 'all', sourceIp: alert.sourceIp, includeTestActivity: alert.includesTestActivity })} className={buttonVariants({ variant: 'outline', className: 'mt-5' })}>See all its events</Link></Card>;
}
function SourceEvents({ data, alert }: { data: SourceActivity; alert: AlertDetails }): ReactNode {
  const name = useHoneypotName(), others = data.instances.filter(({ value }) => value !== alert.instanceId), most = data.eventTypes[0]?.count ?? 1, rest = data.events - data.eventTypes.reduce((sum, { count }) => sum + count, 0);
  return <><ul className="mb-4 grid gap-1">{data.instances.map(({ value, honeypotType, count }) => <li key={value} className="flex items-center gap-2"><Mark type={honeypotType} />{name(value)}<span className="ml-auto tabular-nums">{units(count, 'event')}</span></li>)}{!others.length && <li>No events from this IP on another honeypot.</li>}</ul>
    <Bars>{data.eventTypes.map(({ value, count }) => <BarRow key={String(value)} label={value === null ? 'Not available' : eventTypeName(value)} count={count} share={count / most} />)}</Bars>{rest > 0 && <p className="mt-3.5 flex justify-between text-sm text-text-muted"><span>All others</span><span className="tabular-nums">{rest.toLocaleString()}</span></p>}</>;
}

const SHOWN = 10;
function Related({ alert, onOpen }: { alert: AlertDetails; onOpen: (id: string) => void }): ReactNode {
  return <Card><CardTitle>Other honeypots at the same time</CardTitle>
    <p className="mt-1.5 mb-4 text-text-muted">Events from the same source IP, from one hour before to one hour after the alert&rsquo;s events. Related does not mean the same person or attacker: an address can be shared or change.</p>
    <QueryView query={useCorrelations(alert.alertId, alert.includesTestActivity)}>{({ items }) => items.length ? <div className="grid grid-cols-[minmax(0,1fr)] gap-6">{items.map((group) => <Group key={group.from} group={group} instanceId={alert.instanceId} onOpen={onOpen} />)}</div>
      : <EmptyState title="No related activity found">No other honeypot recorded events from this source IP in that time.{!alert.includesTestActivity && ' Test activity is not included.'}</EmptyState>}</QueryView></Card>;
}
function Group({ group, instanceId, onOpen }: { group: Correlation; instanceId: string; onOpen: (id: string) => void }): ReactNode {
  const name = useHoneypotName(), others = group.evidence.filter((event) => event.instanceId !== instanceId), shown = others.slice(0, SHOWN), type = (id: string): string | undefined => group.instances.find((instance) => instance.instanceId === id)?.honeypotType;
  return <section><h3 className="font-semibold">{group.eventCount.toLocaleString()} related events on {group.instances.map((instance) => name(instance.instanceId)).join(' and ')}</h3><p className="mb-3 text-text-muted">From <Time value={group.from} /> to <Time value={group.to} /></p>
    {shown.length > 0 && <div className="-mx-5 border-y"><DataTable label="Events on other honeypots" rows={shown} rowKey={(event) => event.publicationId} columns={[{ header: 'Time', cell: (event) => <Time value={event.time} /> }, { header: 'Honeypot', cell: (event) => <HoneypotName instanceId={event.instanceId} type={type(event.instanceId)} />, className: 'min-w-36' }, { header: 'Category', cell: (event) => event.category, className: 'w-full' },
      { header: 'Service', cell: (event) => <Service value={event.protocol} /> }, { header: 'Details', hideHeader: true, cell: (event) => <ViewButton event={{ eventId: event.publicationId, time: event.time }} onOpen={onOpen} /> }]} /></div>}
    {(others.length > shown.length || group.evidenceTruncated) && <p className="mt-3 text-text-muted">Only the first events are listed. Use &ldquo;See all its events&rdquo; above for the rest.</p>}</section>;
}
