import { Check, ChevronRight } from 'lucide-react';
import type { ReactNode } from 'react';
import { Link, useSearchParams, type LinkProps } from 'react-router';
import {
  useEventFilters,
  useEvents,
  useHoneypotName,
  useHoneypots,
  useLatestReport,
  useLatestReports,
  useOverview,
  useWeek,
} from '@/api/queries';
import type { Alert, Count, Honeypot, Overview, Week } from '@/api/types';
import { ActivityChart, hasGaps, Trend } from '@/components/activity-chart';
import { Captured } from '@/components/captured';
import { CheckComb, cellsOf, score } from '@/components/check-comb';
import { EventType, Service } from '@/components/event-details';
import { Choice, TestActivityFilter, TestActivityNotice, TestLabel } from '@/components/filters';
import { Mark, TYPES } from '@/components/honeypot';
import { HourComb } from '@/components/hour-comb';
import { BarRow, Bars, PageHeader } from '@/components/page';
import { EmptyState, LoadingState, QueryView } from '@/components/states';
import {
  honeypotHealth,
  SeverityIcon,
  severityName,
  StatusIcon,
  StatusText,
  verdict,
  type Tone,
} from '@/components/status';
import { Time, useZone } from '@/components/time';
import { Card, CardTitle } from '@/components/ui/card';
import { eventTypeName, serviceName } from '@/lib/event-types';
import { capital, counted, countsLogins } from '@/lib/rules';
import { alertsLink, eventsLink, type EventSearch } from '@/lib/search';
import { formatClock, formatShort, periodStart, units, zoneName } from '@/lib/time';

const RANGES = { '24h': '24 hours', '7d': '7 days', all: 'All time' } as const;
type Range = keyof typeof RANGES;
type Selection = Pick<EventSearch, 'includeTestActivity'> & { period: Range };
export function OverviewPage(): ReactNode {
  const [address, setAddress] = useSearchParams(),
    { zone } = useZone(),
    named = address.get('period') ?? '',
    period: Range = Object.hasOwn(RANGES, named) ? (named as Range) : '7d',
    includeTestActivity = address.get('test') === '1',
    timeZone = zoneName(zone);
  const change = (next: { period: Range; test: boolean }): void => {
    setAddress({ ...(next.period !== '7d' && { period: next.period }), ...(next.test && { test: '1' }) });
  };
  const query = useOverview({ from: periodStart(period, Date.now(), zone), timeZone, includeTestActivity }),
    week = useWeek({ timeZone, includeTestActivity }),
    honeypots = useHoneypots(),
    nameOf = useHoneypotName(),
    selection = { period, includeTestActivity };
  const typeOf = (instanceId: string): string | undefined =>
    honeypots.data?.items.find((honeypot) => honeypot.sourceId === instanceId || honeypot.instanceId === instanceId)
      ?.honeypotType ?? honeypots.data?.removed.find((honeypot) => honeypot.instanceId === instanceId)?.honeypotType;
  const { title, subtitle } = useHeadline(
    week.isError ? undefined : week.data,
    honeypots.isError ? undefined : honeypots.data?.items,
  );
  return (
    <>
      <PageHeader title={title} name="Overview" subtitle={subtitle} />
      <div className="flex flex-wrap items-center justify-between gap-x-5 gap-y-2">
        <div className="flex items-center gap-3">
          <span aria-hidden className="text-text-muted">
            Period
          </span>
          <Choice
            label="Period"
            value={period}
            options={RANGES}
            onChange={(value) => {
              change({ period: value, test: includeTestActivity });
            }}
          />
        </div>
        <TestActivityFilter
          value={includeTestActivity}
          onChange={(test) => {
            change({ period, test });
          }}
        />
      </div>
      {includeTestActivity && <TestActivityNotice />}
      <div className="flex flex-wrap items-stretch gap-x-10 gap-y-7">
        <section aria-label="Activity by hour and day" className="min-w-0 flex-[999_1_600px]">
          <QueryView query={week} loading="h-72">
            {({ hours }) => <HourComb hours={hours} title={<CardTitle>When attackers came</CardTitle>} />}
          </QueryView>
        </section>
        <Card className="flex-[1_1_300px] p-0">
          <CardTitle className="p-5 pb-2.5">Worth a look</CardTitle>
          <WorthALook
            alerts={query.isError ? undefined : query.data?.recentAlerts}
            failed={query.isError || honeypots.isError}
            honeypots={honeypots.data?.items}
          />
        </Card>
      </div>
      {query.isError ? (
        <Card>
          <QueryView query={query}>{() => null}</QueryView>
        </Card>
      ) : (
        <QueryView query={query} loading="h-32">
          {(data) => <Numbers data={data} week={week.isError ? undefined : week.data} selection={selection} />}
        </QueryView>
      )}
      <div className="flex flex-wrap gap-5">
        {!query.isError && (
          <Card aria-busy={query.isPlaceholderData} className="flex-[999_1_540px]">
            <CardTitle>Events by honeypot</CardTitle>
            <QueryView query={query} loading="mt-4 h-72">
              {({ totals, activity, breakdown, from }) =>
                totals.events ? (
                  <>
                    <ul className="mt-2.5 mb-4 flex flex-wrap gap-x-[18px] gap-y-1.5 text-sm">
                      {breakdown.instances.map(
                        ({ value, count }) =>
                          value !== null && (
                            <li key={value}>
                              <Link
                                {...eventsLink({ ...selection, instanceId: value })}
                                className="inline-flex items-center gap-2 rounded hover:underline"
                              >
                                <Mark type={typeOf(value)} />
                                {nameOf(value)}
                                <span className="text-text-muted tabular-nums">{count.toLocaleString()}</span>
                              </Link>
                            </li>
                          ),
                      )}
                      {hasGaps(activity, from, zone) && (
                        <li className="inline-flex items-center gap-2">
                          <span aria-hidden className="no-record h-3 w-3.5 rounded-[3px]" />
                          Not available
                        </li>
                      )}
                    </ul>
                    <ActivityChart activity={activity} from={from} typeOf={typeOf} />
                  </>
                ) : (
                  <div className="mt-4">
                    <EmptyState title="No events in this period">
                      {period !== 'all' && 'Choose a longer period. '}
                      {!includeTestActivity && 'Test activity is not included. '}Events are counted here for each
                      honeypot.
                    </EmptyState>
                  </div>
                )
              }
            </QueryView>
          </Card>
        )}
        <Card className="flex-[1_1_300px] p-0">
          <CardTitle className="p-5 pb-3.5">Can you trust the honeypots?</CardTitle>
          <QueryView query={honeypots} loading="m-5 h-40 w-auto">
            {({ items }) =>
              items.length ? (
                items.map((honeypot) => <Trust key={honeypot.instanceId} honeypot={honeypot} />)
              ) : (
                <div className="p-5 pt-0">
                  <EmptyState title="No honeypots registered" />
                </div>
              )
            }
          </QueryView>
        </Card>
      </div>
      <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,290px),1fr))] gap-5">
        {!query.isError && (
          <>
            <Card>
              <CardTitle>Busiest sources</CardTitle>
              <QueryView query={query} loading="mt-4 h-48">
                {({ breakdown, totals }) => (
                  <Breakdown
                    items={breakdown.sources}
                    total={totals.events}
                    mono
                    link={(sourceIp) => eventsLink({ ...selection, sourceIp })}
                    empty="Source addresses are listed here once a honeypot is contacted."
                  />
                )}
              </QueryView>
            </Card>
            <Card>
              <CardTitle>What they did</CardTitle>
              <QueryView query={query} loading="mt-4 h-48">
                {({ breakdown, totals }) => (
                  <>
                    <Breakdown
                      items={breakdown.eventTypes}
                      total={totals.events}
                      name={eventTypeName}
                      link={(eventType) => eventsLink({ ...selection, eventType })}
                      empty="Logins, commands and page requests are counted here."
                    />
                    {totals.events > 0 && (
                      <Services items={breakdown.services} link={(service) => eventsLink({ ...selection, service })} />
                    )}
                  </>
                )}
              </QueryView>
            </Card>
          </>
        )}
        <Latest selection={selection} />
      </div>
    </>
  );
}

/** What the last seven days and the latest assessments show, in one sentence. Only facts that are loaded are used. */
function useHeadline(
  week: Week | undefined,
  honeypots: Honeypot[] | undefined,
): { title: string; subtitle: ReactNode } {
  const { data: stored } = useEventFilters(),
    { zone } = useZone();
  if (!week) return { title: 'Overview', subtitle: null };
  const { events, alerts, uniqueSourceIps } = week.totals,
    latest =
      honeypots?.map(({ name, latestAssessment }) => ({
        name,
        counts: latestAssessment?.state === 'completed' ? latestAssessment.counts : null,
      })) ?? [];
  const broken = latest.filter(({ counts }) => (counts?.Failed ?? 0) > 0),
    failed = broken.reduce((sum, { counts }) => sum + counts!.Failed, 0),
    open = latest.reduce((sum, { counts }) => sum + (counts ? counts.Warning + counts['Not Assessed'] : 0), 0),
    missing = latest.filter(({ counts }) => counts === null);
  const caught = alerts
    ? `${units(alerts, 'alert')} this week`
    : events
      ? `${units(events, 'event')} this week`
      : stored && !stored.eventTypes.length
        ? 'Nothing caught yet'
        : 'Nothing caught this week';
  const title = broken.length
    ? `${caught}, and ${broken.length === 1 ? `${broken[0]!.name} needs` : `${broken.length} honeypots need`} fixing`
    : `${caught}${!alerts && events ? ' and no alerts' : ''}`;
  const checks = !latest.length
    ? ''
    : broken.length
      ? `${units(failed, 'check')} failed when ${broken.length === 1 ? 'it was' : 'they were'} last assessed.`
      : missing.length === latest.length
        ? 'No honeypot has been assessed yet, so it is not known whether they work.'
        : missing.length
          ? `${missing.map(({ name }) => name).join(' and ')} ${missing.length === 1 ? 'has' : 'have'} not been assessed.`
          : open
            ? `${units(open, 'check')} gave a warning or could not be assessed.`
            : `${latest.length === 2 ? 'Both honeypots' : latest.length === 1 ? 'The honeypot' : 'All honeypots'} passed every check when last assessed.`;
  return {
    title,
    subtitle: `${events ? `${units(events, 'event')} from ${units(uniqueSourceIps, 'source')} since ${formatShort(week.from, zone).split(',')[0]}. ` : ''}${checks}`,
  };
}

function LookRow({
  icon,
  title,
  note,
  link,
}: {
  icon: ReactNode;
  title: ReactNode;
  note: ReactNode;
  link: LinkProps;
}): ReactNode {
  return (
    <li className="row items-start">
      <span className="mt-0.5">{icon}</span>
      <div className="min-w-0 flex-1">
        <Link {...link} className="row-link font-semibold [overflow-wrap:anywhere]">
          {title}
        </Link>
        <p className="mt-0.5 text-sm text-text-muted [overflow-wrap:anywhere]">{note}</p>
      </div>
      <ChevronRight aria-hidden className="mt-1 size-4 shrink-0 text-text-muted" />
    </li>
  );
}
const LOOK = 3;
/** Failed checks first, then the newest alerts, then what is stopped, not known or has a warning. */
function WorthALook({
  alerts,
  honeypots,
  failed,
}: {
  alerts: Alert[] | undefined;
  honeypots: Honeypot[] | undefined;
  failed: boolean;
}): ReactNode {
  const reports = useLatestReports(honeypots?.map(({ instanceId }) => instanceId) ?? []);
  if (failed || reports.some(({ isError }) => isError))
    return (
      <p className="px-5 pb-6">
        Alerts and check results could not be loaded, so it is not known whether something needs you. Use Refresh to try
        again.
      </p>
    );
  if (!alerts || !honeypots || reports.some(({ data }) => !data))
    return (
      <div className="px-5 pb-5">
        <LoadingState className="h-36" />
      </div>
    );
  const all = honeypots.map((honeypot, index) => ({
      ...honeypot,
      checks: reports[index]!.data!.report?.checks ?? null,
    })),
    unassessed = all.filter(({ checks }) => !checks);
  const about = (instanceId: string, checkId?: string): LinkProps => ({
    to: {
      pathname: '/assurance',
      search: new URLSearchParams({ honeypot: instanceId, ...(checkId && { check: checkId }) }).toString(),
    },
  });
  const group = (statuses: string[], tone: Tone, text: (count: number, name: string) => string): ReactNode[] =>
    all.flatMap(({ instanceId, name, checks }) => {
      const found = checks?.filter(({ status }) => statuses.includes(status)) ?? [];
      return found.length
        ? [
            <LookRow
              key={`${tone} ${instanceId}`}
              icon={<StatusIcon tone={tone} className="size-4.5" />}
              title={text(found.length, name)}
              note={found.map(({ title }) => title).join(', ')}
              link={about(instanceId, found[0]!.checkId)}
            />,
          ]
        : [];
    });
  const rows = [
    ...group(['Failed'], 'danger', (count, name) => `${name} failed ${count === 1 ? 'a check' : `${count} checks`}`),
    ...alerts.map((alert) => (
      <LookRow
        key={alert.alertId}
        icon={<SeverityIcon value={alert.severity} className="size-4.5" />}
        title={`${countsLogins(alert.rule) ? capital(counted(alert)) : alert.rule.title} on ${TYPES[alert.honeypotType]?.name ?? alert.honeypotType}`}
        link={{ to: `/alerts/${encodeURIComponent(alert.alertId)}` }}
        note={
          <>
            {severityName(alert.severity)} severity, <Time value={alert.detectedAt} short />
            {', '}
            <Captured value={alert.sourceIp} />
            {alert.includesTestActivity && (
              <>
                {' '}
                <TestLabel />
              </>
            )}
          </>
        }
      />
    )),
    ...all
      .filter(({ status }) => status === 'stopped')
      .map(({ instanceId, name }) => (
        <LookRow
          key={`stopped ${instanceId}`}
          icon={<StatusIcon tone="unknown" className="size-4.5" />}
          title={`${name} is stopped`}
          note="It records nothing until it is started again."
          link={{ to: `/honeypots/${encodeURIComponent(instanceId)}` }}
        />
      )),
    ...group(['Warning'], 'warning', (count, name) => `${name} has ${count === 1 ? 'a warning' : `${count} warnings`}`),
    ...(unassessed.length < all.length
      ? unassessed.map(({ instanceId, name }) => (
          <LookRow
            key={`none ${instanceId}`}
            icon={<StatusIcon tone="unknown" className="size-4.5" />}
            title={`${name} has not been assessed`}
            note="It is not known whether it works."
            link={about(instanceId)}
          />
        ))
      : []),
    ...group(['Not Assessed'], 'unknown', (count, name) => `${units(count, 'check')} of ${name} not assessed`),
    ...all
      .filter(({ checks, statusReason }) => checks && statusReason === 'outdated')
      .map(({ instanceId, name }) => (
        <LookRow
          key={`old ${instanceId}`}
          icon={<StatusIcon tone="unknown" className="size-4.5" />}
          title={`${name} was last assessed more than 24 hours ago`}
          note="Its current status is not known."
          link={about(instanceId)}
        />
      )),
    ...all
      .filter(({ checks, status, statusReason }) => checks && status === 'available' && statusReason === 'operation')
      .map(({ instanceId, name }) => (
        <LookRow
          key={`started ${instanceId}`}
          icon={<StatusIcon tone="unknown" className="size-4.5" />}
          title={`${name} has not been assessed since it started`}
          note="It answered when it was started."
          link={about(instanceId)}
        />
      )),
  ];
  if (rows.length) return <ul>{rows.slice(0, LOOK)}</ul>;
  const unknown = unassessed.length === all.length;
  return (
    <div className="px-5 pt-2 pb-6">
      <p className="flex items-center gap-2.5 font-semibold">
        {unknown ? (
          <StatusIcon tone="unknown" className="size-4.5" />
        ) : (
          <Check aria-hidden strokeWidth={1.8} className="size-4.5 text-passed" />
        )}
        {unknown ? 'Not checked yet' : 'Nothing needs you'}
      </p>
      <p className="mt-1.5 text-text-muted">
        {unknown ? (
          <>
            Alerts and failed checks are listed here.{' '}
            <Link to="/assurance" className="link text-text">
              Request the first assessment
            </Link>{' '}
            to know if the honeypots work.
          </>
        ) : (
          'No alerts in this period, and every check passed when the honeypots were last assessed.'
        )}
      </p>
    </div>
  );
}

const LARGE = 20;
/** Only for the last seven days, and only if the week before them is complete. */
function compared(now: number, before: number | undefined): string | null {
  if (before === undefined) return null;
  if (now === before) return 'The same as the week before';
  const amount =
    before >= LARGE
      ? `${Math.round((Math.abs(now - before) / before) * 100)}%`
      : Math.abs(now - before).toLocaleString();
  return amount === '0%'
    ? 'About the same as the week before'
    : `${amount} ${now > before ? 'more' : before >= LARGE ? 'less' : 'fewer'} than the week before`;
}
function Numbers({
  data: { totals, from },
  week,
  selection,
}: {
  data: Overview;
  week: Week | undefined;
  selection: Selection;
}): ReactNode {
  const before = selection.period === '7d' ? (week?.previous ?? undefined) : undefined,
    since = from ? (
      <>
        Since <Time value={from} short />
      </>
    ) : (
      'All time'
    );
  const cells = [
    {
      label: 'Events',
      key: 'events',
      link: eventsLink(selection),
      note: compared(totals.events, before?.events) ?? since,
    },
    {
      label: 'Source IPs',
      key: 'uniqueSourceIps',
      link: eventsLink(selection),
      note: compared(totals.uniqueSourceIps, before?.uniqueSourceIps) ?? since,
    },
    {
      label: 'Failed logins',
      key: 'failedLogins',
      link: null,
      note: totals.failedLogins
        ? `${Math.max(1, Math.round((100 * totals.failedLogins) / totals.events))}% of all events`
        : 'None in this period',
    },
    {
      label: 'Alerts',
      key: 'alerts',
      link: alertsLink(selection),
      note: totals.alerts ? (compared(totals.alerts, before?.alerts) ?? since) : 'None in this period',
    },
  ] as const;
  return (
    <section
      aria-label="In numbers"
      className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,230px),1fr))] gap-px overflow-hidden rounded-card border bg-line"
    >
      {cells.map(({ label, key, link, note }) => (
        <div key={key} className="min-w-0 bg-panel px-5 py-[18px]">
          <h2 className="text-text-muted">{label}</h2>
          <div className="mt-1 flex items-end justify-between gap-3">
            <p className="font-display text-[38px] leading-[1.1] font-[650]">
              {link ? (
                <Link
                  {...link}
                  aria-label={`${totals[key].toLocaleString()} ${label.toLowerCase()}, show them`}
                  className="rounded hover:underline"
                >
                  {totals[key].toLocaleString()}
                </Link>
              ) : (
                totals[key].toLocaleString()
              )}
            </p>
            {week && (
              <span title="The last 7 days">
                <Trend values={week.days.map((day) => (day.available ? day[key] : null))} />
              </span>
            )}
          </div>
          <p className="mt-1.5 text-sm text-text-muted">{note}</p>
        </div>
      ))}
    </section>
  );
}
/** An old result is not shown as if it were current. A failure stays visible until a newer assessment replaces it. */
function Trust({ honeypot }: { honeypot: Honeypot }): ReactNode {
  const { instanceId, name, latestAssessment, statusReason } = honeypot,
    outdated = statusReason === 'outdated' || statusReason === 'operation';
  return (
    <div className="row gap-3.5">
      <QueryView query={useLatestReport(instanceId)} loading="h-16">
        {({ report }) => {
          const cells = cellsOf(report),
            result = verdict(report ?? latestAssessment);
          return (
            <>
              <CheckComb name={name} cells={cells} className="w-[116px] shrink-0" />
              <div className="min-w-0">
                <Link
                  to={{ pathname: '/assurance', search: new URLSearchParams({ honeypot: instanceId }).toString() }}
                  className="row-link font-semibold [overflow-wrap:anywhere]"
                >
                  {name}
                </Link>
                <p className="mt-1">
                  <StatusText
                    {...((outdated && result.tone === 'success') || honeypot.status === 'stopped'
                      ? honeypotHealth(honeypot)
                      : result)}
                  />
                </p>
                <p className="mt-1 text-sm text-text-muted">
                  {report ? score(cells) : 'No assessment yet'}
                  {report && outdated && (
                    <>
                      . Assessed <Time value={report.completedAt} short />.
                    </>
                  )}
                </p>
              </div>
            </>
          );
        }}
      </QueryView>
    </div>
  );
}

const SHOWN = 5,
  MAX_FILTER_LENGTH = 200;
/** The most frequent values. The rest is one line, so the numbers always add up to the total. */
function Breakdown({
  items,
  total,
  name,
  link,
  empty,
  mono,
}: {
  items: Count[];
  total: number;
  name?: (value: string) => string;
  link: (value: string) => LinkProps;
  empty: string;
  mono?: boolean;
}): ReactNode {
  if (!items.length) return <p className="mt-2 text-text-muted">{empty}</p>;
  const shown = items.slice(0, SHOWN),
    most = shown[0]!.count,
    rest = total - shown.reduce((sum, { count }) => sum + count, 0);
  const label = (value: string): ReactNode =>
    mono ? (
      <Captured value={value} className="font-mono text-[13.5px]" />
    ) : name ? (
      name(value)
    ) : (
      <Captured value={value} />
    );
  return (
    <div className="mt-4">
      <Bars>
        {shown.map(({ value, count }) => (
          <BarRow
            key={`value ${value}`}
            count={count}
            share={count / most}
            label={
              value === null ? (
                <span className="text-text-muted">Not available</span>
              ) : value.length > MAX_FILTER_LENGTH ? (
                <Captured value={value} truncate />
              ) : (
                <Link {...link(value)} className="rounded hover:underline">
                  {label(value)}
                </Link>
              )
            }
          />
        ))}
      </Bars>
      {rest > 0 && (
        <p className="mt-3.5 flex justify-between text-sm text-text-muted">
          <span>All others</span>
          <span className="tabular-nums">{rest.toLocaleString()}</span>
        </p>
      )}
    </div>
  );
}
function Services({ items, link }: { items: Count[]; link: (value: string) => LinkProps }): ReactNode {
  return (
    <div className="mt-5 border-t pt-3.5 text-sm">
      <h3 className="text-text-muted">By service</h3>
      <ul className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1.5">
        {items.map(({ value, count }) => (
          <li key={`value ${value}`} className="flex min-w-0 gap-1.5">
            <span className="min-w-0 truncate">
              {value === null ? (
                <span className="text-text-muted">Not available</span>
              ) : value.length > MAX_FILTER_LENGTH ? (
                <Captured value={value} truncate />
              ) : (
                <Link {...link(value)} className="rounded hover:underline">
                  {serviceName(value)}
                </Link>
              )}
            </span>
            <span className="text-text-muted tabular-nums">{count.toLocaleString()}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
function Latest({ selection }: { selection: Selection }): ReactNode {
  const { zone } = useZone(),
    query = useEvents({ includeTestActivity: selection.includeTestActivity, order: 'newest', limit: 6 });
  return (
    <Card className="overflow-hidden p-0">
      <div className="flex items-baseline justify-between gap-3 p-5 pb-2">
        <CardTitle>Latest events</CardTitle>
        <Link {...eventsLink(selection)} className="link text-sm">
          All events
        </Link>
      </div>
      <QueryView query={query} loading="m-5 h-64 w-auto">
        {({ items }) =>
          items.length ? (
            <ul>
              {items.map((event) => (
                <li key={event.eventId} className="row py-[9px]">
                  <time
                    dateTime={event.time}
                    title={formatShort(event.time, zone)}
                    className="shrink-0 text-text-muted tabular-nums"
                  >
                    {formatClock(event.time, zone).slice(0, 5)}
                  </time>
                  <Mark type={event.honeypotType} />
                  <Link
                    {...eventsLink({ ...selection, period: 'all' }, event.eventId)}
                    className="row-link min-w-0 truncate"
                  >
                    <EventType value={event.eventType} />
                    {event.service && (
                      <span className="text-text-muted">
                        {' '}
                        on <Service value={event.service} />
                      </span>
                    )}
                  </Link>
                  {event.testActivity && <TestLabel />}
                </li>
              ))}
            </ul>
          ) : (
            <p className="px-5 pt-1.5 pb-6 text-text-muted">New events show up here after you refresh.</p>
          )
        }
      </QueryView>
    </Card>
  );
}
