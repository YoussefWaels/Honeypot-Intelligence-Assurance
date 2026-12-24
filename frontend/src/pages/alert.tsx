import type { ReactNode } from 'react';
import { Link, useParams, useSearchParams } from 'react-router';
import { ApiError } from '@/api/client';
import { useAlert, useAlertSource, useCorrelations, useDetectionRules, useHoneypotName } from '@/api/queries';
import type { AlertDetails, Correlation, Evidence, SourceActivity } from '@/api/types';
import { Captured } from '@/components/captured';
import { DataTable, type Column } from '@/components/data-table';
import { EventSheet, Service, ViewButton } from '@/components/event-details';
import { TestLabel } from '@/components/filters';
import { HoneypotName, Mark } from '@/components/honeypot';
import { BackLink, CountBars, PageHeader, PageTitle } from '@/components/page';
import { EmptyState, LoadingState, QueryView } from '@/components/states';
import { SeverityIcon, severityName } from '@/components/status';
import { Time, useZone } from '@/components/time';
import { buttonVariants } from '@/components/ui/button';
import { Card, CardTitle } from '@/components/ui/card';
import { eventTypeName } from '@/lib/event-types';
import { burstLength, capital, condition, counted, countsLogins } from '@/lib/rules';
import { eventsLink, sourceLink, UUID } from '@/lib/search';
import { formatClock, formatDuration, formatWindow, units } from '@/lib/time';

const mono = 'font-mono text-[13.5px]';
const Back = (): ReactNode => <BackLink to="/alerts">All alerts</BackLink>;
export function AlertPage(): ReactNode {
  const { alertId = '' } = useParams(),
    [address, setAddress] = useSearchParams(),
    query = useAlert(alertId),
    named = address.get('event') ?? '';
  if (query.error instanceof ApiError && [400, 404].includes(query.error.status))
    return (
      <>
        <Back />
        <PageHeader key="missing" title="Alert not found" subtitle="No alert has this address." />
      </>
    );
  if (!query.data || query.isError)
    return (
      <>
        <Back />
        <PageHeader key="waiting" title="Alert" />
        <Card>
          {query.isError ? <QueryView query={query}>{() => null}</QueryView> : <LoadingState className="h-96" />}
        </Card>
      </>
    );
  const alert = query.data,
    open = (eventId: string | null): void => {
      setAddress(eventId ? { event: eventId } : {}, { replace: true });
    };
  return (
    <>
      <Back />
      <Banner alert={alert} />
      <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,340px),1fr))] gap-5">
        <Observed alert={alert} />
        <Meaning alert={alert} />
      </div>
      <Rule alert={alert} />
      <div className="flex flex-wrap items-start gap-5">
        <EvidenceEvents alert={alert} onOpen={open} />
        <Source alert={alert} />
      </div>
      <Related alert={alert} onOpen={open} />
      {UUID.test(named) && (
        <EventSheet
          id={named}
          includeTestActivity={alert.includesTestActivity}
          onClose={() => {
            open(null);
          }}
        />
      )}
    </>
  );
}
function Banner({ alert }: { alert: AlertDetails }): ReactNode {
  const place = usePlace(alert),
    {
      rule,
      matches: { count, countIsMinimum },
    } = alert,
    logins = countsLogins(rule),
    more = count - rule.threshold,
    reached = Date.parse(alert.observedTo) - Date.parse(alert.observedFrom),
    service = alert.evidence[0]?.service;
  return (
    <section
      aria-label="Summary"
      className={`flex flex-wrap items-center justify-between gap-x-10 gap-y-[18px] rounded-[14px] px-7 py-[26px] ${alert.severity === 'high' ? 'bg-[#4a2325]' : alert.severity === 'low' ? 'bg-[#29434c]' : 'bg-[#46301d]'}`}
    >
      <div className="min-w-0 flex-[999_1_420px]">
        <p className="mb-2.5 flex items-center gap-2 font-semibold">
          <SeverityIcon value={alert.severity} />
          {severityName(alert.severity)} severity{alert.includesTestActivity && <TestLabel />}
        </p>
        <PageTitle
          title={
            logins
              ? `${alert.sourceIp} failed to log in ${countIsMinimum ? 'at least ' : ''}${count.toLocaleString()} times in ${formatDuration(burstLength(alert))}`
              : `${rule.title} from ${alert.sourceIp}`
          }
          name={alert.rule.title}
        />
        <p className="mt-2.5 max-w-[64ch] text-[#d5e2e1]">
          The rule needs {condition(rule)}. This source reached that{' '}
          {(logins || count > 1) && `in ${formatDuration(reached)} `}on {place}
          {!logins
            ? '.'
            : more > 0
              ? `, then failed ${countIsMinimum ? 'at least ' : ''}${more.toLocaleString()} more ${more === 1 ? 'time' : 'times'}.`
              : ', then stopped.'}
        </p>
      </div>
      <dl className="grid flex-[1_1_240px] grid-cols-[auto_minmax(0,1fr)] gap-x-[18px] gap-y-2 [&>dt]:text-subtle">
        <dt>Source IP</dt>
        <dd>
          <Captured value={alert.sourceIp} className={mono} />
        </dd>
        <dt>Honeypot</dt>
        <dd>
          <Link to={`/honeypots/${encodeURIComponent(alert.instanceId)}`} className="rounded hover:underline">
            <HoneypotName instanceId={alert.instanceId} type={alert.honeypotType} />
          </Link>
        </dd>
        {service && (
          <>
            <dt>Service</dt>
            <dd>
              <Service value={service} />
            </dd>
          </>
        )}
        <dt>Rule used</dt>
        <dd>{logins ? `${rule.threshold} within ${units(rule.windowSeconds, 'second')}` : rule.title}</dd>
        <dt>First seen</dt>
        <dd>
          <Time value={alert.observedFrom} />
        </dd>
        <dt>Last seen</dt>
        <dd>
          <Time value={alert.matches.lastAt} />
        </dd>
        <dt>Detected</dt>
        <dd>
          <Time value={alert.detectedAt} />
        </dd>
      </dl>
    </section>
  );
}
/** Where the activity was counted. One rule counts all honeypots together, so naming the one of the last event would mislead. */
function usePlace({ rule: { key }, instanceId }: AlertDetails): string {
  const name = useHoneypotName(),
    rule = useDetectionRules().data?.items.find((item) => item.key === key);
  return rule?.acrossHoneypots ? 'all honeypots together' : name(instanceId);
}
/** Only what the events show. */
function Observed({ alert }: { alert: AlertDetails }): ReactNode {
  const place = usePlace(alert),
    names = new Set(alert.evidence.flatMap(({ username }) => (username === null ? [] : [username]))).size;
  return (
    <Card>
      <CardTitle>What was observed</CardTitle>
      <ul className="mt-2.5 grid list-disc gap-1.5 pl-5">
        {countsLogins(alert.rule) ? (
          <>
            <li>
              {alert.rule.threshold} failed logins from one source IP on one honeypot within{' '}
              {formatWindow(alert.rule.windowSeconds)}.
            </li>
            <li>
              {capital(counted(alert))} from <Captured value={alert.sourceIp} /> on {place} until no more came for a
              full time window.
            </li>
          </>
        ) : (
          <li>
            {capital(condition(alert.rule))}, from <Captured value={alert.sourceIp} /> on {place}.
          </li>
        )}
        {names > 0 && <li>{units(names, 'different user name')} in the evidence events.</li>}
        <li>Known test activity: {alert.includesTestActivity ? 'may be included' : 'not included'}.</li>
      </ul>
    </Card>
  );
}
/** Only interpretation, worded as possibilities. */
function Meaning({ alert }: { alert: AlertDetails }): ReactNode {
  const { meaning, category } = alert.rule;
  return (
    <Card className="border-dashed border-line-strong bg-transparent">
      <CardTitle>What this may mean</CardTitle>
      <div className="mt-2.5 grid gap-2">
        {meaning && <p>{meaning}</p>}
        <p className="text-text-muted">This is an interpretation, not proof. The alert does not show:</p>
        <ul className="list-disc space-y-1 pl-5 text-text-muted">
          <li>who was responsible, because an address can be shared, hidden behind a proxy or change owner;</li>
          <li>
            {category === 'Commands'
              ? 'whether the command would have worked on a real system, because Cowrie only simulates one.'
              : category === 'Password attacks'
                ? 'whether a login later succeeded. Check the other events from this source IP.'
                : 'what the visitor did next. Check the other events from this source IP.'}
          </li>
        </ul>
      </div>
    </Card>
  );
}

const ordinal = (n: number): string =>
  `${n}${n % 100 >= 11 && n % 100 <= 13 ? 'th' : (['th', 'st', 'nd', 'rd'][n % 10] ?? 'th')}`;
/** The settings are those that were used for this alert, not the current ones. */
function Rule({ alert }: { alert: AlertDetails }): ReactNode {
  const { rule, matches, observedFrom } = alert,
    { data, isError } = useDetectionRules(),
    { zone } = useZone(),
    current = data?.items.find(({ key }) => key === rule.key),
    same = current?.threshold === rule.threshold && current.windowSeconds === rule.windowSeconds && current.enabled;
  const start = Date.parse(observedFrom),
    offsets = matches.offsetsMs.length ? matches.offsetsMs : alert.evidence.map(({ time }) => Date.parse(time) - start),
    windowMs = rule.windowSeconds * 1000,
    burst = burstLength(alert),
    close = !countsLogins(rule) && burst > 0 && burst < windowMs / 10,
    // Events that came close together would be one dot in a long window, so only their own time is drawn.
    length = close ? burst * 1.25 : Math.max(burst, windowMs) * 1.03,
    at = (offset: number): number => Math.min(100, (100 * offset) / length),
    clock = (offset: number): string => formatClock(new Date(start + offset).toISOString(), zone);
  // In a sequence the accepted login comes after the failed ones.
  const last = rule.kind === 'sequence' ? rule.threshold : rule.threshold - 1,
    met = at(offsets[last] ?? Date.parse(alert.observedTo) - start),
    reason = rule.kind === 'sequence' ? 'Login accepted' : `${ordinal(rule.threshold)} ${rule.unit}`;
  return (
    <Card>
      <CardTitle>How the rule was met</CardTitle>
      {last > 0 ? (
        <>
          <p className="mt-1.5 text-text-muted">
            {countsLogins(rule) ? 'Every dot is one failed login.' : 'Every dot is one event that raised the alert.'}{' '}
            {close
              ? `All came well within the time window of ${formatWindow(rule.windowSeconds)}.`
              : `The shaded part is the first ${formatWindow(rule.windowSeconds)}.`}
            {offsets.length < matches.count && ` Only the first ${offsets.length} are drawn.`}
          </p>
          <div
            role="img"
            aria-label={`${capital(counted(alert))} from ${clock(0)}. ${rule.kind === 'sequence' ? 'The accepted login' : `The ${ordinal(rule.threshold)}`} came after ${formatDuration(Date.parse(alert.observedTo) - start)} and raised the alert.`}
            className="relative mx-2 mt-[18px] h-28 text-sm"
          >
            <span
              className="absolute inset-y-[26px] left-0 rounded-[6px] bg-selected"
              style={{ width: `${at(windowMs)}%` }}
            />
            <span className="absolute inset-x-0 top-14 border-t border-line-strong" />
            <span
              className="absolute top-[22px] bottom-[26px] border-l-2 border-dashed border-text"
              style={{ left: `${met}%` }}
            />
            <span
              className="absolute top-0 font-semibold whitespace-nowrap"
              style={met > 55 ? { right: `${100 - met}%` } : { left: `${met}%` }}
            >
              {reason}, alert raised
            </span>
            {offsets.map((offset, index) => (
              <span
                key={index}
                title={clock(offset)}
                className="absolute top-[50px] -ml-1.5 size-3 rounded-full ring-2 ring-panel"
                style={{ left: `${at(offset)}%`, background: index <= last ? '#ffdc85' : '#b38422' }}
              />
            ))}
            <span className="absolute bottom-0 left-0 text-xs text-text-muted">{clock(0)}</span>
            <span className="absolute right-0 bottom-0 text-xs text-text-muted">{clock(length)}</span>
          </div>
        </>
      ) : (
        <p className="mt-1.5">
          One {rule.unit} is enough. It came at {clock(0)}. More of the same belongs to this alert until none comes for{' '}
          {formatWindow(rule.windowSeconds)}.
        </p>
      )}
      <div className="mt-4 grid gap-1 border-t pt-4 text-sm text-text-muted">
        <p>{rule.explanation}</p>
        <p>
          These are the settings at the time of the alert, revision{' '}
          <span className="font-mono text-xs [overflow-wrap:anywhere]">{rule.revisionId}</span>.
          {current &&
            !isError &&
            (same
              ? ' They are still in use.'
              : current.enabled
                ? ` The rule now uses ${condition({ ...rule, threshold: current.threshold, windowSeconds: current.windowSeconds })}${current.threshold === 1 ? `, and ${formatWindow(current.windowSeconds)} for the same alert` : ''}.`
                : ' The rule is now switched off.')}{' '}
          <Link to={`/alerts/settings/${encodeURIComponent(rule.key)}`} className="link text-text">
            See the rule
          </Link>
        </p>
      </div>
    </Card>
  );
}
function EvidenceEvents({ alert, onOpen }: { alert: AlertDetails; onOpen: (id: string) => void }): ReactNode {
  const { zone } = useZone(),
    logins = countsLogins(alert.rule),
    later = alert.matches.count - alert.evidence.length,
    named = alert.evidence.every(({ username, password }) => username !== null || password !== null),
    columns: Column<Evidence>[] = [
      { header: 'No.', cell: (_event, index) => <span className="text-text-muted">{index + 1}</span> },
      { header: 'Time', cell: (event) => <time dateTime={event.time}>{formatClock(event.time, zone)}</time> },
      ...(new Set(alert.evidence.map(({ instanceId }) => instanceId)).size > 1
        ? [
            {
              header: 'Honeypot',
              cell: (event: Evidence) => <HoneypotName instanceId={event.instanceId} type={event.honeypotType} />,
              className: 'min-w-36',
            },
          ]
        : []),
      ...(named
        ? [
            {
              header: 'User name',
              cell: (event: Evidence) => <Captured value={event.username} truncate className={mono} />,
              className: 'max-w-48',
            },
            { header: 'Password', cell: (event: Evidence) => <Captured value={event.password} className={mono} /> },
          ]
        : [
            {
              header: 'Event',
              cell: (event: Evidence) => (event.eventType === null ? 'Not available' : eventTypeName(event.eventType)),
            },
            {
              header: 'Message',
              cell: (event: Evidence) => <Captured value={event.message} truncate className={mono} />,
              className: 'max-w-80',
            },
          ]),
      {
        header: 'Details',
        hideHeader: true,
        cell: (event) => <ViewButton event={event} onOpen={onOpen} />,
        className: 'text-right',
      },
    ];
  return (
    <Card className="flex-[999_1_480px] overflow-hidden p-0">
      <CardTitle className="p-5 pb-3">Evidence events</CardTitle>
      {alert.evidence.length ? (
        <DataTable label="Evidence events" columns={columns} rows={alert.evidence} rowKey={(event) => event.eventId} />
      ) : (
        <div className="px-5">
          <EmptyState title="Evidence not available" />
        </div>
      )}
      <p className="border-t px-5 pt-3.5 pb-[18px] text-text-muted">
        {alert.evidence.length === 1
          ? 'The event that raised this alert.'
          : `The ${alert.evidence.length} events that raised this alert, oldest first.`}
        {logins
          ? later > 0 &&
            ` ${alert.matches.countIsMinimum ? 'At least ' : ''}${later.toLocaleString()} later failed logins belong to it too. They are in the list of events from this source IP.`
          : ' Later events of the same kind are in the list of events from this source IP.'}
      </p>
    </Card>
  );
}
/** Everything recorded from this address, whenever it was. */
function Source({ alert }: { alert: AlertDetails }): ReactNode {
  return (
    <Card className="flex-[1_1_290px]">
      <CardTitle>Related activity</CardTitle>
      <p className="mt-1.5 mb-4 text-sm text-text-muted">
        Everything recorded from the same source IP. Related does not prove that it is the same attacker.
      </p>
      <QueryView query={useAlertSource(alert.alertId)} loading="h-48">
        {(data) => <SourceEvents data={data} alert={alert} />}
      </QueryView>
      <div className="mt-5 flex flex-wrap gap-2">
        <Link
          {...sourceLink({ period: 'all', sourceIp: alert.sourceIp, includeTestActivity: alert.includesTestActivity })}
          className={buttonVariants({ variant: 'outline' })}
        >
          Summary of this source IP
        </Link>
        <Link
          {...eventsLink({ period: 'all', sourceIp: alert.sourceIp, includeTestActivity: alert.includesTestActivity })}
          className={buttonVariants({ variant: 'outline' })}
        >
          See all its events
        </Link>
      </div>
    </Card>
  );
}
function SourceEvents({ data, alert }: { data: SourceActivity; alert: AlertDetails }): ReactNode {
  const name = useHoneypotName(),
    others = data.instances.filter(({ value }) => value !== alert.instanceId);
  return (
    <>
      <ul className="mb-4 grid gap-1">
        {data.instances.map(({ value, honeypotType, count }) => (
          <li key={value} className="flex items-center gap-2">
            <Mark type={honeypotType} />
            {name(value)}
            <span className="ml-auto tabular-nums">{units(count, 'event')}</span>
          </li>
        ))}
        {!others.length && <li>No events from this IP on another honeypot.</li>}
      </ul>
      <CountBars items={data.eventTypes} total={data.events} name={eventTypeName} />
    </>
  );
}

const SHOWN = 10;
function Related({ alert, onOpen }: { alert: AlertDetails; onOpen: (id: string) => void }): ReactNode {
  return (
    <Card>
      <CardTitle>Other honeypots at the same time</CardTitle>
      <p className="mt-1.5 mb-4 text-text-muted">
        Events from the same source IP, from one hour before to one hour after the alert&rsquo;s events. Related does
        not mean the same person or attacker: an address can be shared or change.
      </p>
      <QueryView query={useCorrelations(alert.alertId, alert.includesTestActivity)}>
        {({ items }) =>
          items.length ? (
            <div className="grid grid-cols-[minmax(0,1fr)] gap-6">
              {items.map((group) => (
                <Group key={group.from} group={group} instanceId={alert.instanceId} onOpen={onOpen} />
              ))}
            </div>
          ) : (
            <EmptyState title="No related activity found">
              No other honeypot recorded events from this source IP in that time.
              {!alert.includesTestActivity && ' Test activity is not included.'}
            </EmptyState>
          )
        }
      </QueryView>
    </Card>
  );
}
function Group({
  group,
  instanceId,
  onOpen,
}: {
  group: Correlation;
  instanceId: string;
  onOpen: (id: string) => void;
}): ReactNode {
  const name = useHoneypotName(),
    others = group.evidence.filter((event) => event.instanceId !== instanceId),
    shown = others.slice(0, SHOWN),
    type = (id: string): string | undefined =>
      group.instances.find((instance) => instance.instanceId === id)?.honeypotType;
  return (
    <section>
      <h3 className="font-semibold">
        {group.eventCount.toLocaleString()} related events on{' '}
        {group.instances.map((instance) => name(instance.instanceId)).join(' and ')}
      </h3>
      <p className="mb-3 text-text-muted">
        From <Time value={group.from} /> to <Time value={group.to} />
      </p>
      {shown.length > 0 && (
        <div className="-mx-5 border-y">
          <DataTable
            label="Events on other honeypots"
            rows={shown}
            rowKey={(event) => event.publicationId}
            columns={[
              { header: 'Time', cell: (event) => <Time value={event.time} /> },
              {
                header: 'Honeypot',
                cell: (event) => <HoneypotName instanceId={event.instanceId} type={type(event.instanceId)} />,
                className: 'min-w-36',
              },
              { header: 'Category', cell: (event) => event.category, className: 'w-full' },
              { header: 'Service', cell: (event) => <Service value={event.protocol} /> },
              {
                header: 'Details',
                hideHeader: true,
                cell: (event) => (
                  <ViewButton event={{ eventId: event.publicationId, time: event.time }} onOpen={onOpen} />
                ),
              },
            ]}
          />
        </div>
      )}
      {(others.length > shown.length || group.evidenceTruncated) && (
        <p className="mt-3 text-text-muted">
          Only the first events are listed. Use &ldquo;See all its events&rdquo; above for the rest.
        </p>
      )}
    </section>
  );
}
