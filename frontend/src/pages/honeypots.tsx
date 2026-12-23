import { Plus } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { Link, useParams } from 'react-router';
import { useEvents, useHoneypot, useHoneypotName, useHoneypots, useLatestReport, useWeek } from '@/api/queries';
import { ApiError } from '@/api/client';
import type { Honeypot, RemovedHoneypot, Week } from '@/api/types';
import { CheckComb, cellsOf, score } from '@/components/check-comb';
import { EventType, Service } from '@/components/event-details';
import { honeypotColor, honeypotRole, Mark, TYPES } from '@/components/honeypot';
import {
  HoneypotControls,
  NewHoneypot,
  OtherOperations,
  useOperations,
  type Operations,
} from '@/components/honeypot-operations';
import { BackLink, Facts, PageHeader } from '@/components/page';
import { ReportView } from '@/components/report';
import { EmptyState, LoadingState, QueryView } from '@/components/states';
import { honeypotHealth, operationalStatus, StatusBadge, StatusText, verdict } from '@/components/status';
import { Time, useZone } from '@/components/time';
import { Button, buttonVariants } from '@/components/ui/button';
import { Card, CardTitle } from '@/components/ui/card';
import { serviceName } from '@/lib/event-types';
import { alertsLink, eventsLink } from '@/lib/search';
import { formatBucket, units, zoneName } from '@/lib/time';

const services = ({ expectedServices }: Honeypot): string =>
  expectedServices.map(({ name, protocol, port }) => `${name} (${protocol} ${port})`).join(', ') || 'None';
const assurance = (instanceId: string) => ({
  pathname: '/assurance',
  search: new URLSearchParams({ honeypot: instanceId }).toString(),
});
const useCurrentWeek = () => {
  const { zone } = useZone();
  return useWeek({ timeZone: zoneName(zone), includeTestActivity: false });
};

export function HoneypotsPage(): ReactNode {
  const query = useHoneypots(),
    operations = useOperations(),
    [adding, setAdding] = useState(false);
  return (
    <>
      <PageHeader
        title="Honeypots"
        subtitle="Each honeypot pretends to be a real server and records whoever connects."
        actions={
          <Button
            aria-expanded={adding}
            onClick={() => {
              setAdding(!adding);
            }}
          >
            <Plus aria-hidden />
            New honeypot
          </Button>
        }
      />
      {adding && (
        <NewHoneypot
          onClose={() => {
            setAdding(false);
          }}
        />
      )}
      <OtherOperations operations={operations} removed={query.data?.removed ?? []} />
      <QueryView query={query} loading="h-[36rem]">
        {({ items, removed }) => (
          <>
            {items.length ? (
              <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,420px),1fr))] gap-5">
                {items.map((honeypot) => (
                  <Panel key={honeypot.instanceId} honeypot={honeypot} operations={operations} />
                ))}
              </div>
            ) : (
              <Card>
                <EmptyState title="No honeypots registered">
                  Registered honeypots are shown here with their activity and checks.
                </EmptyState>
              </Card>
            )}
            {removed.length > 0 && <Removed honeypots={removed} />}
          </>
        )}
      </QueryView>
    </>
  );
}
function Removed({ honeypots }: { honeypots: RemovedHoneypot[] }): ReactNode {
  return (
    <Card className="overflow-hidden p-0">
      <CardTitle className="p-5 pb-3.5">Removed honeypots</CardTitle>
      <ul aria-label="Removed honeypots">
        {honeypots.map(({ instanceId, name, honeypotType, removedAt }) => (
          <li key={instanceId} className="flex flex-wrap items-center gap-x-[22px] gap-y-1 border-t px-5 py-[13px]">
            <span className="inline-flex min-w-0 flex-[2_1_220px] items-center gap-2 [overflow-wrap:anywhere]">
              <Mark type={honeypotType} />
              {name}
            </span>
            <span className="flex-[1_1_180px] text-sm text-text-muted">
              Removed <Time value={removedAt} short />
            </span>
            <Link {...eventsLink({ instanceId, period: 'all' })} aria-label={`Events of ${name}`} className="link">
              Events
            </Link>
          </li>
        ))}
      </ul>
    </Card>
  );
}
/** Whether it is running and whether it passed its checks are two different results. */
function Panel({ honeypot, operations }: { honeypot: Honeypot; operations: Operations }): ReactNode {
  const { instanceId, name, honeypotType } = honeypot,
    week = useCurrentWeek();
  return (
    <Card className="overflow-hidden p-0">
      <div aria-hidden className="h-[5px]" style={{ background: honeypotColor(honeypotType) }} />
      <div className="grid gap-[22px] p-5">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <h2 className="font-display text-[26px] leading-tight font-[650] [overflow-wrap:anywhere]">
              <Link to={`/honeypots/${encodeURIComponent(instanceId)}`} className="rounded hover:underline">
                {name}
              </Link>
            </h2>
            <p className="mt-1 text-text-muted">{honeypotRole(honeypot)}</p>
          </div>
          <StatusBadge {...operationalStatus(honeypot)} />
        </div>
        <HoneypotControls honeypot={honeypot} operations={operations} />
        <QueryView query={week} loading="h-72">
          {(data) => <Activity week={data} instanceId={instanceId} type={honeypotType} />}
        </QueryView>
        <Checks instanceId={instanceId} name={name} />
        <LastEvent instanceId={instanceId} />
      </div>
    </Card>
  );
}
function Activity({ week, instanceId, type }: { week: Week; instanceId: string; type: string }): ReactNode {
  const { zone } = useZone(),
    own = week.instances.find((instance) => instance.instanceId === instanceId);
  if (!own) return <EmptyState title="Activity not available" />;
  const most = Math.max(1, ...own.days.map(({ count }) => count)),
    color = honeypotColor(type),
    number = 'font-display text-[28px] leading-tight font-[650]';
  return (
    <>
      <dl className="grid grid-cols-3 gap-3.5">
        {(
          [
            ['Events, 7 days', own.events, eventsLink({ instanceId })],
            ['Source IPs', own.uniqueSourceIps, null],
            ['Alerts', own.alerts, alertsLink({ instanceId })],
          ] as const
        ).map(([label, value, link]) => (
          <div key={label}>
            <dt className="text-text-muted">{label}</dt>
            <dd className={`mt-0.5 ${number}`}>
              {link ? (
                <Link {...link} className="rounded hover:underline">
                  {value.toLocaleString()}
                </Link>
              ) : (
                value.toLocaleString()
              )}
            </dd>
          </div>
        ))}
      </dl>
      <div>
        <div className="flex justify-between gap-3">
          <h3 className="font-semibold">Daily events</h3>
          <span className="text-text-muted">
            Most in a day: {Math.max(...own.days.map(({ count }) => count)).toLocaleString()}
          </span>
        </div>
        <ul className="mt-2.5 flex gap-0.5">
          {own.days.map(({ start, count, available }) => {
            const text = `${formatBucket(start, 'day', zone, true)}: ${available ? units(count, 'event') : 'not available'}`;
            return (
              <li key={start} title={text} className="min-w-0 flex-1">
                <span className="sr-only">{text}</span>
                <span aria-hidden className="flex h-[84px] items-end justify-center border-b border-[#3a5a64]">
                  <span
                    className={
                      available ? 'w-full max-w-6 rounded-t-[4px]' : 'no-record h-2 w-full max-w-6 rounded-t-[4px]'
                    }
                    style={available ? { background: color, height: `${(count / most) * 100}%` } : undefined}
                  />
                </span>
                <span aria-hidden className="mt-1.5 block text-center text-xs text-text-muted">
                  {formatBucket(start, 'day', zone)}
                </span>
              </li>
            );
          })}
        </ul>
        {own.days.some(({ available }) => !available) && (
          <p className="mt-2 flex items-center gap-2 text-xs text-text-muted">
            <span aria-hidden className="no-record h-3 w-3.5 rounded-[3px]" />
            Not available: nothing was received on that day.
          </p>
        )}
      </div>
      <div>
        <h3 className="font-semibold">Services</h3>
        {own.services.length ? (
          <ul className="mt-2.5 grid gap-3">
            {own.services.map(({ value, count }) => (
              <li
                key={String(value)}
                className="grid grid-cols-[minmax(64px,auto)_minmax(0,1fr)_48px] items-center gap-3"
              >
                <span className="max-w-32 truncate">
                  {value === null ? (
                    'Not available'
                  ) : (
                    <Link {...eventsLink({ instanceId, service: value })} className="rounded hover:underline">
                      {serviceName(value)}
                    </Link>
                  )}
                </span>
                <span aria-hidden className="h-2 overflow-hidden rounded-[4px] bg-selected">
                  <span
                    className="block h-full rounded-r-[4px]"
                    style={{ background: color, width: `${(count / own.events) * 100}%` }}
                  />
                </span>
                <span className="text-right tabular-nums">{count.toLocaleString()}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-1 text-text-muted">Services are listed here once someone uses them.</p>
        )}
      </div>
    </>
  );
}
function Checks({ instanceId, name }: { instanceId: string; name: string }): ReactNode {
  return (
    <div className="border-t pt-5">
      <QueryView query={useLatestReport(instanceId)} loading="h-24">
        {({ report }) => {
          const cells = cellsOf(report);
          return (
            <div className="flex flex-wrap items-center gap-5">
              <CheckComb name={name} cells={cells} className="w-[170px] shrink-0" />
              <div className="min-w-0 flex-[1_1_120px]">
                <p>
                  <StatusText {...verdict(report)} className="font-semibold" />
                </p>
                <p className="mt-1 mb-2.5 text-text-muted">
                  {report ? (
                    <>
                      {score(cells)}. Assessed <Time value={report.completedAt} short />.
                    </>
                  ) : (
                    'No assessment yet.'
                  )}
                </p>
                <Link
                  to={assurance(instanceId)}
                  aria-label={`See the checks of ${name}`}
                  className={buttonVariants({ variant: 'outline' })}
                >
                  See the checks
                </Link>
              </div>
            </div>
          );
        }}
      </QueryView>
    </div>
  );
}
function LastEvent({ instanceId }: { instanceId: string }): ReactNode {
  return (
    <div className="text-sm text-text-muted">
      <QueryView query={useEvents({ instanceId, includeTestActivity: false, order: 'newest', limit: 1 })} loading="h-5">
        {({ items: [event] }) =>
          event ? (
            <p>
              Last event: <Time value={event.time} short />,{' '}
              <Link {...eventsLink({ instanceId, period: 'all' }, event.eventId)} className="link">
                <EventType value={event.eventType} />
              </Link>
              {event.service && (
                <>
                  {' '}
                  on <Service value={event.service} />
                </>
              )}
            </p>
          ) : (
            <p>Last event: none yet</p>
          )
        }
      </QueryView>
    </div>
  );
}

export function HoneypotPage(): ReactNode {
  const { instanceId = '' } = useParams(),
    query = useHoneypot(instanceId),
    name = useHoneypotName()(instanceId),
    removed = useHoneypots().data?.removed.some((honeypot) => honeypot.instanceId === instanceId),
    operations = useOperations();
  if (removed)
    return (
      <>
        <PageHeader
          key="removed"
          title={`${name} was removed`}
          subtitle="It records nothing any more. Its events, alerts and assessments stay."
        />
        <Link {...eventsLink({ instanceId, period: 'all' })} className="link justify-self-start">
          See its events
        </Link>
        <BackLink to="/honeypots">All honeypots</BackLink>
      </>
    );
  if (query.error instanceof ApiError && query.error.status === 404)
    return (
      <>
        <PageHeader title="Honeypot not found" subtitle="No honeypot has this address." />
        <BackLink to="/honeypots">All honeypots</BackLink>
      </>
    );
  // The title is only known once the honeypot is loaded, so the header is mounted with it.
  if (!query.data || query.isError)
    return (
      <>
        <PageHeader key="waiting" title="Honeypot" />
        <Card>
          {query.isError ? <QueryView query={query}>{() => null}</QueryView> : <LoadingState className="h-96" />}
        </Card>
      </>
    );
  const honeypot = query.data,
    health = honeypotHealth(honeypot),
    { honeypotType } = honeypot;
  return (
    <>
      <BackLink to="/honeypots">All honeypots</BackLink>
      <PageHeader
        key="loaded"
        title={honeypot.name}
        subtitle={honeypotRole(honeypot)}
        actions={<StatusBadge {...operationalStatus(honeypot)} />}
      />
      <div className="flex flex-wrap items-start gap-5">
        <Card className="flex-[1_1_420px] overflow-hidden p-0">
          <div aria-hidden className="h-[5px]" style={{ background: honeypotColor(honeypotType) }} />
          <div className="grid gap-[22px] p-5">
            <HoneypotControls honeypot={honeypot} operations={operations} />
            {operations.error}
            <CurrentActivity honeypot={honeypot} />
            <LastEvent instanceId={instanceId} />
          </div>
        </Card>
        <Card className="flex-[1_1_420px]">
          <CardTitle className="mb-2">Details</CardTitle>
          <Facts
            items={[
              [
                'Status',
                <>
                  <StatusText {...health} />
                  <span className="block text-sm text-text-muted">{health.detail}</span>
                </>,
              ],
              ['Instance ID', honeypot.instanceId],
              ['Type', TYPES[honeypotType]?.name ?? honeypotType],
              ['Expected services', services(honeypot)],
              ['Address', honeypot.connection.host],
              ['Network', honeypot.connection.network ?? 'Not available'],
              ['Management', honeypot.managementMode === 'managed' ? 'Managed by this project' : 'External'],
              ['Event source', honeypot.sourceId],
              [
                'Last assessed',
                honeypot.latestAssessment?.completedAt ? (
                  <Time value={honeypot.latestAssessment.completedAt} both />
                ) : (
                  'Never'
                ),
              ],
            ]}
          />
        </Card>
      </div>
      <Card>
        <div className="mb-4 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
          <CardTitle>Latest assessment</CardTitle>
          <Link to={assurance(instanceId)} className="link">
            Open in assurance
          </Link>
        </div>
        <LatestReport instanceId={instanceId} />
      </Card>
    </>
  );
}
function CurrentActivity({ honeypot: { instanceId, honeypotType } }: { honeypot: Honeypot }): ReactNode {
  return (
    <QueryView query={useCurrentWeek()} loading="h-72">
      {(data) => <Activity week={data} instanceId={instanceId} type={honeypotType} />}
    </QueryView>
  );
}
function LatestReport({ instanceId }: { instanceId: string }): ReactNode {
  return (
    <QueryView query={useLatestReport(instanceId)} loading="h-96">
      {({ report }) =>
        report ? (
          <ReportView report={report} />
        ) : (
          <EmptyState title="No completed assessment">
            The status stays unknown until an assessment is completed.
          </EmptyState>
        )
      }
    </QueryView>
  );
}
