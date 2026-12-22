import type { ReactNode } from 'react';
import { Link, useSearchParams, type LinkProps } from 'react-router';
import { useHoneypotName, useOverview } from '@/api/queries';
import type { Count } from '@/api/types';
import { ActivityChart } from '@/components/activity-chart';
import { Captured } from '@/components/captured';
import { FilterBar, PeriodFilter, TestActivityFilter, TestActivityNotice, TestLabel } from '@/components/filters';
import { NumberCard, PageHeader } from '@/components/page';
import { EmptyState, QueryView } from '@/components/states';
import { assessmentStatus, honeypotHealth, StatusDot } from '@/components/status';
import { Time } from '@/components/time';
import { Card, CardTitle } from '@/components/ui/card';
import { eventsLink } from '@/lib/search';
import { PERIODS, periodStart } from '@/lib/time';

const more = 'rounded text-sm text-accent-foreground hover:underline';
const RANGES = { '24h': PERIODS['24h'], '7d': PERIODS['7d'], all: PERIODS.all } as const;
type Range = keyof typeof RANGES;
export function OverviewPage(): ReactNode {
  const [address, setAddress] = useSearchParams(), named = address.get('period') ?? '', period: Range = Object.hasOwn(RANGES, named) ? named as Range : '7d', includeTestActivity = address.get('test') === '1', name = useHoneypotName();
  const change = (next: { period: Range; test: boolean }): void => { setAddress({ ...next.period !== '7d' && { period: next.period }, ...next.test && { test: '1' } }); };
  const query = useOverview({ from: periodStart(period), includeTestActivity }), selection = { period, includeTestActivity };
  const alertsLink = (alertId?: string): LinkProps => ({ to: { pathname: '/alerts', search: new URLSearchParams({ period, ...includeTestActivity && { test: '1' }, ...alertId && { alert: alertId } }).toString() } });
  return <><PageHeader title="Security overview"><FilterBar><PeriodFilter value={period} options={RANGES} onChange={(value) => { change({ period: value, test: includeTestActivity }); }} /><TestActivityFilter value={includeTestActivity} onChange={(test) => { change({ period, test }); }} /></FilterBar></PageHeader>
    {includeTestActivity && <TestActivityNotice />}
    <QueryView query={query}>{({ totals, activity, breakdown, from, recentAlerts, honeypots }) => {
      const healthy = honeypots.filter((honeypot) => honeypotHealth(honeypot).tone === 'success').length, all = honeypots.length > 0 && healthy === honeypots.length;
      const since = from ? <>Since <Time value={from} /></> : PERIODS.all;
      return <div className="space-y-4" aria-busy={query.isPlaceholderData}>
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <NumberCard label="Events" value={totals.events.toLocaleString()} tone="info" note={since} link={eventsLink(selection)} />
          <NumberCard label="Unique source IPs" value={totals.uniqueSourceIps.toLocaleString()} tone="info" note={since} link={eventsLink(selection)} />
          <NumberCard label="Alerts" value={totals.alerts.toLocaleString()} tone="warning" note={since} link={alertsLink()} />
          <NumberCard label="Healthy honeypots" value={`${healthy}/${honeypots.length}`} tone={all ? 'success' : 'plain'} note="All checks passed in the last 24 hours" link={{ to: '/honeypots' }} />
        </div>
        <div className="grid gap-4 lg:grid-cols-3">
          <Card className="lg:col-span-2"><CardTitle className="mb-4">Event activity</CardTitle>
            {totals.events ? <ActivityChart activity={activity} from={from} /> : <EmptyState title="No events in this period">{period !== 'all' && 'Choose a longer period. '}{!includeTestActivity && 'Test activity is not included.'}</EmptyState>}</Card>
          <Card><div className="mb-3 flex items-baseline justify-between"><CardTitle>Instances</CardTitle><Link to="/honeypots" className={more}>All honeypots</Link></div>
            {honeypots.length ? <ul className="divide-y">{honeypots.map((honeypot) => { const health = honeypotHealth(honeypot), latest = honeypot.latestAssessment; return <li key={honeypot.instanceId} className="flex gap-3 py-3 text-sm">
              <span className="flex h-5 items-center"><StatusDot tone={health.tone} /></span><div className="min-w-0 flex-1"><div className="flex items-baseline justify-between gap-3"><Link to={`/honeypots/${encodeURIComponent(honeypot.instanceId)}`} className="min-w-0 rounded font-medium [overflow-wrap:anywhere] hover:underline">{honeypot.name}</Link><span className="shrink-0 text-subtle" title={health.detail}>{health.label}</span></div>
                <p className="mt-0.5 text-xs text-muted-foreground">Latest assessment: {latest ? <><span className="text-subtle">{assessmentStatus(latest).label}</span>, <Time value={latest.completedAt} /></> : 'Not available'}</p></div></li>; })}</ul>
              : <EmptyState title="No honeypots registered" />}</Card>
        </div>
        <Card><div className="mb-3 flex items-baseline justify-between"><CardTitle>Recent alerts</CardTitle><Link {...alertsLink()} className={more}>All alerts</Link></div>
          {recentAlerts.length ? <ul className="divide-y">{recentAlerts.map((alert) => <li key={alert.alertId} className="flex items-center gap-3 py-3 text-sm">
            <StatusDot tone="warning" /><div className="flex min-w-0 flex-1 flex-wrap items-center justify-between gap-x-4 gap-y-1"><span className="min-w-0 [overflow-wrap:anywhere]"><Link {...alertsLink(alert.alertId)} className="rounded font-medium hover:underline">{alert.rule.title}</Link>{' '}<span className="text-muted-foreground">from {alert.sourceIp}</span>{alert.includesTestActivity && <> <TestLabel /></>}</span><span className="text-subtle"><Time value={alert.detectedAt} /></span></div></li>)}</ul>
            : <EmptyState title="No alerts in this period" />}</Card>
        {totals.events > 0 && <div className="grid gap-4 lg:grid-cols-3">
          <Breakdown title="Events by honeypot" items={breakdown.instances} total={totals.events} name={name} link={(instanceId) => eventsLink({ ...selection, instanceId })} />
          <Breakdown title="Events by type" items={breakdown.eventTypes} total={totals.events} link={(eventType) => eventsLink({ ...selection, eventType })} />
          <Breakdown title="Events by service" items={breakdown.services} total={totals.events} link={(service) => eventsLink({ ...selection, service })} /></div>}
      </div>; }}</QueryView></>;
}

const SHOWN = 6, MAX_FILTER_LENGTH = 200;
/** The most frequent values. The rest is one row, so the rows always add up to the total. */
function Breakdown({ title, items, total, name, link }: { title: string; items: Count[]; total: number; name?: (value: string) => string; link: (value: string) => LinkProps }): ReactNode {
  const shown = items.slice(0, SHOWN), rest = total - shown.reduce((sum, { count }) => sum + count, 0);
  const row = (key: string, label: ReactNode, count: number): ReactNode => <li key={key} className="py-2 text-sm"><div className="flex items-baseline justify-between gap-4"><span className="min-w-0 [overflow-wrap:anywhere]">{label}</span><span className="tabular-nums text-subtle">{count.toLocaleString()}</span></div>
    <div aria-hidden className="mt-1.5 h-1.5 rounded-full bg-background"><div className="h-full rounded-full bg-info" style={{ width: `${Math.max(1, count / total * 100)}%` }} /></div></li>;
  return <Card><CardTitle className="mb-2">{title}</CardTitle><ul>
    {shown.map(({ value, count }) => row(`value ${value}`, value === null ? <span className="text-muted-foreground">Not available</span> : value.length > MAX_FILTER_LENGTH ? <Captured value={value} truncate /> : <Link {...link(value)} className="rounded hover:underline">{name ? name(value) : <Captured value={value} />}</Link>, count))}
    {rest > 0 && row('rest', <span className="text-muted-foreground">All others</span>, rest)}</ul></Card>;
}
