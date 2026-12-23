import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { useAlerts, useHoneypotName, useSourceActivity } from '@/api/queries';
import type { SourceActivity } from '@/api/types';
import { Captured } from '@/components/captured';
import {
  FilterBar,
  MissingFilters,
  SourceIpFilter,
  TestActivityFilter,
  TestActivityNotice,
  useRangeFilter,
} from '@/components/filters';
import { HoneypotName } from '@/components/honeypot';
import { BackLink, CountBars, Facts, PageHeader } from '@/components/page';
import { EmptyState, QueryView } from '@/components/states';
import { Time, useZone } from '@/components/time';
import { buttonVariants } from '@/components/ui/button';
import { Card, CardTitle } from '@/components/ui/card';
import { eventTypeName, serviceName } from '@/lib/event-types';
import { alertsLink, DEFAULT_SEARCH, eventsLink, searchRange, useEventSearch, type EventSearch } from '@/lib/search';
import { units } from '@/lib/time';
import { AlertRow } from './alerts';
import { Matching } from './events';

const SHOWN_ALERTS = 5;
/** What one source IP did, whether or not it raised an alert. The address is captured, so it stays out of the page's address and title. */
export function SourcePage(): ReactNode {
  const { search, change, missing } = useEventSearch('/sources'),
    { period, range } = useRangeFilter({ search, change }),
    { sourceIp, includeTestActivity } = search;
  // Only what this page can filter by.
  const selection: EventSearch = {
    ...DEFAULT_SEARCH,
    period: search.period,
    from: search.from,
    to: search.to,
    sourceIp,
    includeTestActivity,
  };
  return (
    <>
      <BackLink {...eventsLink(selection)}>Events</BackLink>
      <PageHeader
        title={sourceIp ? `What ${sourceIp} did` : 'Source IP summary'}
        name="Source IP summary"
        subtitle="Everything the honeypots recorded from one address. Several people can share an address, and one person can use several."
      />
      <Card className="grid gap-3">
        <FilterBar>
          {period}
          <SourceIpFilter
            value={sourceIp}
            onChange={(value) => {
              change({ sourceIp: value });
            }}
          />
        </FilterBar>
        {range}
      </Card>
      {includeTestActivity && <TestActivityNotice />}
      <MissingFilters missing={missing} />
      <div className="-mb-2 flex justify-end">
        <TestActivityFilter
          value={includeTestActivity}
          onChange={(value) => {
            change({ includeTestActivity: value });
          }}
        />
      </div>
      {sourceIp ? (
        <Summary search={selection} />
      ) : (
        <Card>
          <EmptyState title="No address chosen">
            Enter a source IP above, or open an event and select &ldquo;Summary of this source IP&rdquo;.
          </EmptyState>
        </Card>
      )}
    </>
  );
}

function Summary({ search }: { search: EventSearch }): ReactNode {
  const { zone } = useZone(),
    query = useSourceActivity({
      ...searchRange(search, zone),
      sourceIp: search.sourceIp,
      includeTestActivity: search.includeTestActivity,
    });
  return (
    <QueryView query={query} loading="h-96">
      {(data) =>
        data.events ? (
          <Activity data={data} search={search} />
        ) : (
          <Card>
            <EmptyState title="Nothing recorded from this address">
              {search.period !== 'all' && 'Choose a longer period. '}
              {!search.includeTestActivity && 'Test activity is not included.'}
            </EmptyState>
          </Card>
        )
      }
    </QueryView>
  );
}
function Activity({ data, search }: { data: SourceActivity; search: EventSearch }): ReactNode {
  const name = useHoneypotName(),
    { instances, eventTypes, services, events, failedLogins, firstAt, lastAt } = data,
    columns = 'grid grid-cols-[repeat(auto-fit,minmax(min(100%,300px),1fr))] gap-5';
  return (
    <>
      <div className={columns}>
        <Card>
          <CardTitle>In short</CardTitle>
          <p className="mt-2.5">
            <Captured value={search.sourceIp} className="font-mono text-[13.5px]" /> caused {units(events, 'event')} on{' '}
            {instances.length === 1 ? name(instances[0]!.value) : units(instances.length, 'honeypot')}
            {failedLogins > 0 && `, including ${units(failedLogins, 'failed login')}`}.
          </p>
          <Facts
            className="mt-3"
            items={[
              ['First seen', <Time value={firstAt} />],
              ['Last seen', <Time value={lastAt} />],
              ['Events', events.toLocaleString()],
              ['Failed logins', failedLogins.toLocaleString()],
            ]}
          />
          <Link {...eventsLink(search)} className={buttonVariants({ variant: 'outline', className: 'mt-4' })}>
            See all its events
          </Link>
        </Card>
        <Card>
          <CardTitle>Honeypots it contacted</CardTitle>
          <ul className="mt-2.5 grid gap-2">
            {instances.map(({ value, honeypotType, count }) => (
              <li key={value} className="flex items-center justify-between gap-3">
                <HoneypotName instanceId={value} type={honeypotType} />
                <span className="tabular-nums">{units(count, 'event')}</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>
      <Card>
        <CardTitle>When it was active</CardTitle>
        <div className="mt-4">
          <Matching search={search} page={undefined} />
        </div>
      </Card>
      <div className={columns}>
        <Card>
          <CardTitle>What it did</CardTitle>
          <div className="mt-4">
            <CountBars items={eventTypes} total={events} name={eventTypeName} />
          </div>
        </Card>
        <Card>
          <CardTitle>Services it used</CardTitle>
          <div className="mt-4">
            <CountBars items={services} total={events} name={serviceName} />
          </div>
        </Card>
      </div>
      <Alerts search={search} />
    </>
  );
}
function Alerts({ search }: { search: EventSearch }): ReactNode {
  const { zone } = useZone(),
    query = useAlerts({
      ...searchRange(search, zone),
      sourceIp: search.sourceIp,
      includeTestActivity: search.includeTestActivity,
      limit: SHOWN_ALERTS,
    });
  return (
    <Card className="overflow-hidden p-0">
      <div className="flex items-baseline justify-between gap-3 p-5 pb-3">
        <CardTitle>Alerts it raised</CardTitle>
        <Link {...alertsLink(search)} className="link text-sm">
          All its alerts
        </Link>
      </div>
      <QueryView query={query} loading="h-32 rounded-none">
        {({ items, total }) =>
          items.length ? (
            <>
              <ul aria-label="Alerts">
                {items.map((alert) => (
                  <AlertRow key={alert.alertId} alert={alert} />
                ))}
              </ul>
              {total > items.length && (
                <p className="border-t px-5 py-3.5 text-text-muted">
                  Only the latest {items.length} of {total.toLocaleString()} are listed.
                </p>
              )}
            </>
          ) : (
            <p className="px-5 pb-5 text-text-muted">
              None. Its activity did not meet a detection rule in this period.
            </p>
          )
        }
      </QueryView>
    </Card>
  );
}
