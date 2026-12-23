import { Download } from 'lucide-react';
import { useMemo, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { useEventActivity, useEventFilters, useEvents, useHoneypotName, useHoneypots } from '@/api/queries';
import type { EventActivity, EventPage, EventSummary } from '@/api/types';
import { Captured, visibleText } from '@/components/captured';
import { DataTable, Pagination, type Column } from '@/components/data-table';
import { EventPanel, EventType, Service, Timeline, ViewButton, type Listing } from '@/components/event-details';
import { ExportPanel } from '@/components/export';
import {
  Choice,
  FilterBar,
  MissingFilters,
  Notice,
  SourceIpFilter,
  TestActivityFilter,
  TestActivityNotice,
  TestLabel,
  useRangeFilter,
} from '@/components/filters';
import { HoneypotName } from '@/components/honeypot';
import { PageHeader } from '@/components/page';
import { EmptyState, QueryView } from '@/components/states';
import { Time, useZone } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Field, Select } from '@/components/ui/field';
import { eventTypeOption, serviceName } from '@/lib/event-types';
import { searchRange, sourceLink, toQuery, useEventSearch } from '@/lib/search';
import { fillBuckets, zoneName } from '@/lib/time';

type Explorer = ReturnType<typeof useEventSearch>;
export function EventsPage(): ReactNode {
  const { zone } = useZone(),
    explorer = useEventSearch(),
    { search, change, pages, missing } = explorer,
    query = useEvents({ ...toQuery(search, zone), limit: 25, cursor: pages.cursor }),
    [exporting, setExporting] = useState(false),
    opener = useRef<HTMLButtonElement>(null);
  const narrowed = Boolean(
      search.instanceId || search.sourceIp || search.eventType || search.service || search.related,
    ),
    list = { onOpen: explorer.open, selected: explorer.eventId };
  return (
    <>
      <PageHeader
        title="Events"
        subtitle="Everything the honeypots recorded. Captured text is always shown as plain text."
        actions={
          <Button
            ref={opener}
            variant="outline"
            size="lg"
            aria-expanded={exporting}
            onClick={() => {
              setExporting(!exporting);
            }}
          >
            <Download aria-hidden />
            Export CSV
          </Button>
        }
      />
      {exporting && (
        <ExportPanel
          search={search}
          page={query.isPlaceholderData || query.isError ? undefined : query.data}
          onClose={() => {
            setExporting(false);
            opener.current?.focus();
          }}
        />
      )}
      <Card className="grid gap-[18px]">
        <Filters explorer={explorer} />
        <Matching search={search} page={query.isError ? undefined : query.data} />
      </Card>
      {search.includeTestActivity && <TestActivityNotice />}
      <MissingFilters missing={missing} />
      {search.sourceIp && (
        <Link
          {...sourceLink({
            period: search.period,
            from: search.from,
            to: search.to,
            sourceIp: search.sourceIp,
            includeTestActivity: search.includeTestActivity,
          })}
          className="link w-fit"
        >
          Summary of this source IP
        </Link>
      )}
      {search.related && (
        <Notice>
          <strong className="font-semibold">
            Related activity: same {search.related.by === 'source' ? 'source IP' : 'session'} as one event.
          </strong>{' '}
          {search.related.by === 'source'
            ? 'Several people can share an address, and one person can use several.'
            : 'A session is one connection to one honeypot.'}{' '}
          This does not prove that the same attacker is responsible.{' '}
          <button
            type="button"
            className="link"
            onClick={() => {
              explorer.open(search.related!.eventId);
            }}
          >
            Show that event
          </button>
        </Notice>
      )}
      <div className="-mb-2 flex flex-wrap items-center justify-between gap-x-5 gap-y-2.5">
        <div className="flex flex-wrap gap-2.5">
          <Choice
            label="View"
            value={search.view}
            options={{ list: 'List', timeline: 'Timeline' }}
            onChange={(view) => {
              change({ view });
            }}
          />
          <Choice
            label="Order"
            value={search.order}
            options={{ newest: 'Newest first', oldest: 'Oldest first' }}
            onChange={(order) => {
              change({ order });
            }}
          />
        </div>
        <TestActivityFilter
          value={search.includeTestActivity}
          onChange={(includeTestActivity) => {
            change({ includeTestActivity });
          }}
        />
      </div>
      <div className="flex items-start gap-5 max-wide:flex-col max-wide:*:w-full">
        <Card aria-busy={query.isPlaceholderData} className="min-w-0 flex-1 overflow-hidden p-0">
          <QueryView query={query} loading="h-[36rem] rounded-none">
            {({ items, nextCursor }) =>
              items.length ? (
                <>
                  {search.view === 'timeline' ? (
                    <Timeline events={items} {...list} />
                  ) : (
                    <EventTable events={items} {...list} />
                  )}
                  <Pagination pages={pages} nextCursor={nextCursor} busy={query.isPlaceholderData} />
                </>
              ) : (
                <div className="p-6">
                  <EmptyState title={narrowed || search.period !== 'all' ? 'No events match' : 'No events recorded'}>
                    {narrowed
                      ? 'Remove a filter or choose a longer period.'
                      : search.period !== 'all'
                        ? 'Choose a longer period.'
                        : 'Events appear here when a honeypot records activity.'}
                    {!search.includeTestActivity && ' Test activity is not included.'}
                  </EmptyState>
                </div>
              )
            }
          </QueryView>
        </Card>
        {explorer.eventId && (
          <EventPanel
            id={explorer.eventId}
            includeTestActivity={search.includeTestActivity}
            onClose={() => {
              explorer.open(null);
            }}
          />
        )}
      </div>
    </>
  );
}

/** How many events match, and when they happened. It has no order or page, so it stays while those change. */
export function Matching({ search, page }: { search: Explorer['search']; page: EventPage | undefined }): ReactNode {
  const { zone } = useZone(),
    { order: _order, ...filters } = toQuery(search, zone),
    query = useEventActivity({ ...filters, timeZone: zoneName(zone) }),
    { from, to } = searchRange(search, zone),
    activity = query.isError ? undefined : query.data;
  return (
    <div>
      <QueryView query={query} loading="h-11">
        {(data) => <Strip activity={data} />}
      </QueryView>
      <div className="flex flex-wrap justify-between gap-x-5 gap-y-1 border-t border-[#3a5a64] pt-1.5 text-xs text-text-muted">
        <span>{from ? <Time value={from} short /> : 'First event'}</span>
        <p role="status" className="text-text">
          {page && (
            <>
              <span className="font-semibold">
                {page.totalIsMinimum && 'More than '}
                {page.total.toLocaleString()} {page.total === 1 ? 'event' : 'events'}
              </span>
              {activity &&
                activity.of > page.total &&
                ` of ${activity.ofIsMinimum ? 'more than ' : ''}${activity.of.toLocaleString()} match`}
            </>
          )}
        </p>
        <span>{to ? <Time value={to} short /> : 'Now'}</span>
      </div>
    </div>
  );
}
function Strip({ activity: { points, bucket, from, to } }: { activity: EventActivity }): ReactNode {
  const { zone } = useZone(),
    bars = useMemo(
      () => fillBuckets(points, bucket, from, to ? Date.parse(to) - 1 : Date.now(), zone),
      [points, bucket, from, to, zone],
    ),
    most = Math.max(1, ...bars.map(({ count }) => count ?? 0));
  return (
    <svg
      viewBox={`0 0 ${bars.length * 4} 44`}
      preserveAspectRatio="none"
      role="img"
      aria-label={`Matching events per ${bucket}. The most in one ${bucket} is ${Math.max(0, ...bars.map(({ count }) => count ?? 0)).toLocaleString()}.`}
      className="block h-11 w-full"
    >
      <path
        d={
          bars
            .map(({ count }, index) =>
              count ? `M${index * 4} 44V${(44 - Math.max(2, (42 * count) / most)).toFixed(1)}h3V44z` : '',
            )
            .join('') || 'M0 44'
        }
        fill="#e8ad35"
      />
    </svg>
  );
}

function Filters({ explorer: { search, change, clear, missing } }: { explorer: Explorer }): ReactNode {
  const { data } = useEventFilters(),
    honeypots = useHoneypots(),
    name = useHoneypotName(),
    { period, range } = useRangeFilter({ search, change });
  const instances = [
    ...new Set([...(honeypots.data?.items.map(({ instanceId }) => instanceId) ?? []), ...(data?.instances ?? [])]),
  ];
  const changed =
    missing.length > 0 ||
    search.period !== '7d' ||
    search.includeTestActivity ||
    Boolean(search.instanceId || search.sourceIp || search.eventType || search.service || search.related);
  return (
    <div className="grid gap-3">
      <FilterBar>
        <ValueFilter
          label="Honeypot"
          all="All honeypots"
          value={search.instanceId}
          values={instances}
          name={name}
          onChange={(instanceId) => {
            change({ instanceId });
          }}
        />
        <ValueFilter
          label="Event type"
          all="All types"
          value={search.eventType}
          values={data?.eventTypes}
          name={eventTypeOption}
          onChange={(eventType) => {
            change({ eventType });
          }}
        />
        <ValueFilter
          label="Service"
          all="All services"
          value={search.service}
          values={data?.services}
          name={serviceName}
          onChange={(service) => {
            change({ service });
          }}
        />
        {period}
        <SourceIpFilter
          value={search.sourceIp}
          onChange={(sourceIp) => {
            change({ sourceIp });
          }}
        />
        {changed && (
          <Button variant="outline" onClick={clear}>
            Clear filters
          </Button>
        )}
      </FilterBar>
      {range}
    </div>
  );
}
/** The current value is always listed, even if no stored event has it. */
function ValueFilter({
  label,
  all,
  value,
  values = [],
  name = visibleText,
  onChange,
}: {
  label: string;
  all: string;
  value: string;
  values?: string[];
  name?: (value: string) => string;
  onChange: (value: string) => void;
}): ReactNode {
  return (
    <Field label={label} className="flex-[1_1_140px]">
      <Select
        value={value}
        onChange={(event) => {
          onChange(event.target.value);
        }}
      >
        <option value="">{all}</option>
        {(value && !values.includes(value) ? [value, ...values] : values).map((item) => (
          <option key={item} value={item}>
            {name(item)}
          </option>
        ))}
      </Select>
    </Field>
  );
}

function EventTable({ events, onOpen, selected }: Listing): ReactNode {
  const columns: Column<EventSummary>[] = [
    { header: 'Time', cell: (event) => <Time value={event.time} short /> },
    {
      header: 'Honeypot',
      cell: (event) => <HoneypotName instanceId={event.instanceId} type={event.honeypotType} />,
      className: selected ? 'min-w-28' : 'min-w-44',
    },
    { header: 'Service', cell: (event) => <Service value={event.service} />, className: 'max-w-32 truncate' },
    {
      header: 'Event',
      cell: (event) => (
        <span className="flex min-w-26 items-center gap-2">
          <span className="min-w-0 [overflow-wrap:anywhere]">
            <EventType value={event.eventType} />
          </span>
          {event.testActivity && <TestLabel />}
        </span>
      ),
      className: 'max-w-64',
    },
    {
      header: 'Source IP',
      cell: (event) => <Captured value={event.sourceIp} className="font-mono text-[13.5px] whitespace-nowrap" />,
    },
    {
      header: 'Details',
      hideHeader: true,
      cell: (event) => <ViewButton event={event} onOpen={onOpen} />,
      className: 'text-right',
    },
  ];
  return (
    <DataTable
      label="Events"
      columns={columns}
      rows={events}
      rowKey={(event) => event.eventId}
      selected={selected}
      compact={Boolean(selected)}
    />
  );
}
