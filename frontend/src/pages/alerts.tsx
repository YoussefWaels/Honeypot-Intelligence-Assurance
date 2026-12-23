import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { useAlerts, useDetectionRules, useOverview } from '@/api/queries';
import type { Alert } from '@/api/types';
import { Captured } from '@/components/captured';
import { Pagination } from '@/components/data-table';
import {
  FilterBar,
  HoneypotFilter,
  MissingFilters,
  SourceIpFilter,
  TestActivityFilter,
  TestActivityNotice,
  TestLabel,
  useRangeFilter,
} from '@/components/filters';
import { HoneypotName } from '@/components/honeypot';
import { PageHeader, Tabs } from '@/components/page';
import { EmptyState, QueryView } from '@/components/states';
import { SeverityBadge, severityName } from '@/components/status';
import { Time, useZone } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Card, CardTitle } from '@/components/ui/card';
import { Field, Select } from '@/components/ui/field';
import { alertsLink, searchRange, SEVERITIES, toAlertQuery, useEventSearch } from '@/lib/search';
import { burstLength, capital, counted } from '@/lib/rules';
import { formatDuration, zoneName } from '@/lib/time';

export const AlertTabs = (): ReactNode => (
  <Tabs
    label="Alert pages"
    items={[
      { to: '/alerts', text: 'Alerts', end: true },
      { to: '/alerts/settings', text: 'Detection rules' },
    ]}
  />
);

export function AlertsPage(): ReactNode {
  const { zone } = useZone(),
    { search, change, clear, pages, missing } = useEventSearch('/alerts'),
    query = useAlerts({ ...toAlertQuery(search, zone), limit: 25, cursor: pages.cursor });
  const { period, range } = useRangeFilter({ search, change }),
    { from, to } = searchRange(search, zone);
  const narrowed =
    missing.length > 0 ||
    search.period !== '7d' ||
    search.includeTestActivity ||
    Boolean(search.instanceId || search.sourceIp || search.severity || search.rule);
  return (
    <>
      <PageHeader title="Alerts" subtitle="Activity that met a detection rule, latest first." actions={<AlertTabs />} />
      <Card className="grid gap-3">
        <FilterBar>
          <Field label="Severity" className="flex-[1_1_140px]">
            <Select
              value={search.severity}
              onChange={(event) => {
                change({ severity: event.target.value });
              }}
            >
              <option value="">All severities</option>
              {SEVERITIES.map((value) => (
                <option key={value} value={value}>
                  {severityName(value)}
                </option>
              ))}
            </Select>
          </Field>
          <RuleFilter
            value={search.rule}
            onChange={(rule) => {
              change({ rule });
            }}
          />
          <HoneypotFilter
            removed
            value={search.instanceId}
            onChange={(instanceId) => {
              change({ instanceId });
            }}
          />
          {period}
          <SourceIpFilter
            value={search.sourceIp}
            onChange={(sourceIp) => {
              change({ sourceIp });
            }}
          />
          {narrowed && (
            <Button variant="outline" onClick={clear}>
              Clear filters
            </Button>
          )}
        </FilterBar>
        {range}
      </Card>
      {search.includeTestActivity && <TestActivityNotice />}
      <MissingFilters missing={missing} />
      <div className="-mb-2 flex flex-wrap items-center justify-between gap-x-5 gap-y-2.5">
        <p role="status" className="text-text-muted">
          {query.data && !query.isError && (
            <>
              <span className="font-semibold text-text">
                {query.data.total.toLocaleString()} {query.data.total === 1 ? 'alert' : 'alerts'}
              </span>
              {from && (
                <>
                  {' '}
                  from <Time value={from} short />
                </>
              )}
              {to && (
                <>
                  {' '}
                  to <Time value={to} short />
                </>
              )}
            </>
          )}
        </p>
        <TestActivityFilter
          value={search.includeTestActivity}
          onChange={(includeTestActivity) => {
            change({ includeTestActivity });
          }}
        />
      </div>
      <Card aria-busy={query.isPlaceholderData} className="overflow-hidden p-0">
        <QueryView query={query} loading="h-96 rounded-none">
          {({ items, nextCursor }) =>
            items.length ? (
              <>
                <ul aria-label="Alerts" className="-mt-px">
                  {items.map((alert) => (
                    <AlertRow key={alert.alertId} alert={alert} />
                  ))}
                </ul>
                <Pagination pages={pages} nextCursor={nextCursor} busy={query.isPlaceholderData} />
              </>
            ) : (
              <div className="p-6">
                <NoAlerts
                  filtered={Boolean(search.instanceId || search.sourceIp || search.severity || search.rule)}
                  limited={search.period !== 'all'}
                  from={from}
                  to={to}
                />
              </div>
            )
          }
        </QueryView>
      </Card>
      <CurrentRules />
    </>
  );
}
function RuleFilter({ value, onChange }: { value: string; onChange: (value: string) => void }): ReactNode {
  const { data } = useDetectionRules(),
    categories = [...new Set(data?.items.map(({ category }) => category))];
  return (
    <Field label="Rule" className="flex-[1_1_190px]">
      <Select
        value={value}
        onChange={(event) => {
          onChange(event.target.value);
        }}
      >
        <option value="">All rules</option>
        {value && !data && <option value={value}>One rule</option>}
        {categories.map((category) => (
          <optgroup key={category} label={category}>
            {data?.items
              .filter((rule) => rule.category === category)
              .map(({ key, title }) => (
                <option key={key} value={key}>
                  {title}
                </option>
              ))}
          </optgroup>
        ))}
      </Select>
    </Field>
  );
}
export function AlertRow({ alert }: { alert: Alert }): ReactNode {
  return (
    <li className="row flex-wrap gap-x-[22px] gap-y-2.5 py-[15px]">
      <span className="flex w-[106px] shrink-0">
        <SeverityBadge value={alert.severity} />
      </span>
      <div className="min-w-0 flex-[2_1_230px]">
        <Link to={`/alerts/${encodeURIComponent(alert.alertId)}`} className="row-link font-semibold">
          {alert.rule.title}
        </Link>
        {alert.includesTestActivity && (
          <>
            {' '}
            <TestLabel />
          </>
        )}
        <p className="mt-0.5 text-sm text-text-muted">
          {capital(counted(alert))}
          {alert.matches.count > 1 && ` in ${formatDuration(burstLength(alert))}`}
        </p>
      </div>
      <div className="min-w-0 flex-[1_1_150px]">
        <Captured value={alert.sourceIp} className="font-mono text-[13.5px]" />
        <p className="mt-[3px] text-sm">
          <HoneypotName instanceId={alert.instanceId} type={alert.honeypotType} />
        </p>
      </div>
      <Ticks alert={alert} />
      <span className="flex-[0_0_158px] text-text-muted nav:text-right">
        <Time value={alert.detectedAt} short />
      </span>
    </li>
  );
}
/** One mark for each event. */
function Ticks({ alert }: { alert: Alert }): ReactNode {
  const { offsetsMs } = alert.matches,
    length = Math.max(burstLength(alert), alert.rule.windowSeconds * 1000) * 1.03;
  return (
    <svg aria-hidden viewBox="0 0 160 24" preserveAspectRatio="none" className="h-6 max-w-[200px] flex-[1_1_140px]">
      <path d="M0 12H160" stroke="#335560" />
      <path
        d={offsetsMs.map((offset) => `M${(2 + (156 * offset) / length).toFixed(1)} 4V20`).join('') || 'M0 0'}
        stroke="#e8ad35"
        strokeWidth="2"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  );
}
function CurrentRules(): ReactNode {
  return (
    <Card className="flex flex-wrap gap-x-10 gap-y-4">
      <div className="min-w-0 flex-[1_1_260px]">
        <CardTitle>The rules that raise alerts</CardTitle>
        <div className="mt-2 mb-1.5 max-w-[60ch]">
          <QueryView query={useDetectionRules()} loading="h-12">
            {({ items }) => <p>{switchedOn(items)} Each looks for one kind of activity from one source IP.</p>}
          </QueryView>
        </div>
        <Link to="/alerts/settings" className="link">
          See or change the rules
        </Link>
      </div>
      <div className="flex-[1_1_260px]">
        <CardTitle>How to read the tick marks</CardTitle>
        <p className="mt-2 max-w-[60ch]">
          Each mark is one event of the alert. Marks packed together mean that much happened within a short time.
        </p>
      </div>
    </Card>
  );
}
export function switchedOn(rules: ReadonlyArray<{ enabled: boolean }>): string {
  const on = rules.filter(({ enabled }) => enabled).length;
  return on === rules.length
    ? `All ${on} rules are switched on.`
    : on
      ? `${on} of ${rules.length} rules are switched on.`
      : 'Every rule is switched off, so no alerts are raised.';
}
/** How many events there were, so an empty list does not look like a rule that never ran. */
function Checked({ from, to }: { from?: string; to?: string }): ReactNode {
  const { zone } = useZone(),
    { data, isError } = useOverview({ from, to, timeZone: zoneName(zone), includeTestActivity: false });
  return data && !isError ? (
    <>
      {data.totals.events.toLocaleString()} {data.totals.events === 1 ? 'event was' : 'events were'} recorded in this
      period, {data.totals.failedLogins.toLocaleString()} of them failed logins.{' '}
    </>
  ) : null;
}
function NoAlerts({
  filtered,
  limited,
  from,
  to,
}: {
  filtered: boolean;
  limited: boolean;
  from?: string;
  to?: string;
}): ReactNode {
  const { data, isError } = useDetectionRules();
  return (
    <EmptyState title={filtered ? 'No alerts match' : limited ? 'No alerts in this period' : 'No alerts yet'}>
      {!filtered && <Checked from={from} to={to} />}
      {filtered
        ? 'Remove a filter or choose a longer period. '
        : limited && (
            <>
              <Link {...alertsLink({ period: 'all' })} className="link text-text">
                Show all time
              </Link>{' '}
              to see older alerts.{' '}
            </>
          )}
      An alert is raised when the activity of one source IP meets a rule.{' '}
      {data && !isError && `${switchedOn(data.items)} `}This project&rsquo;s own tests do not raise alerts.
    </EmptyState>
  );
}
