import { useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { useOverview } from '@/api/queries';
import { ActivityChart } from '@/components/activity-chart';
import { FilterBar, PeriodFilter, TestActivityFilter } from '@/components/filters';
import { NumberCard, PageHeader } from '@/components/page';
import { EmptyState, QueryView } from '@/components/states';
import { honeypotHealth, StatusDot } from '@/components/status';
import { Time } from '@/components/time';
import { Card, CardTitle } from '@/components/ui/card';
import { PERIODS, periodStart, type Period } from '@/lib/time';

const more = 'rounded text-sm text-accent-foreground hover:underline';
export function OverviewPage(): ReactNode {
  const [period, setPeriod] = useState<Period>('7d'), [includeTestActivity, setTest] = useState(false);
  const query = useOverview({ from: periodStart(period), includeTestActivity });
  return <><PageHeader title="Security overview"><FilterBar><PeriodFilter value={period} onChange={setPeriod} /><TestActivityFilter value={includeTestActivity} onChange={setTest} /></FilterBar></PageHeader>
    <QueryView query={query}>{({ totals, activity, from, recentAlerts, honeypots }) => {
      const healthy = honeypots.filter((honeypot) => honeypotHealth(honeypot).tone === 'success').length, all = honeypots.length > 0 && healthy === honeypots.length;
      return <div className="space-y-4" aria-busy={query.isPlaceholderData}>
        <div className="grid gap-4 sm:grid-cols-3">
          <NumberCard label="Events" value={totals.events.toLocaleString()} tone="info" note={PERIODS[period]} />
          <NumberCard label="Alerts" value={totals.alerts.toLocaleString()} tone="warning" note={PERIODS[period]} />
          <NumberCard label="Healthy honeypots" value={`${healthy}/${honeypots.length}`} tone={all ? 'success' : 'plain'} note="All checks passed in the last 24 hours" />
        </div>
        <div className="grid gap-4 lg:grid-cols-3">
          <Card className="lg:col-span-2"><CardTitle className="mb-4">Event activity</CardTitle>
            {totals.events ? <ActivityChart activity={activity} from={from} /> : <EmptyState title="No events in this period">{includeTestActivity ? 'Choose a longer period.' : 'Choose a longer period, or include test activity.'}</EmptyState>}</Card>
          <Card><div className="mb-3 flex items-baseline justify-between"><CardTitle>Instances</CardTitle><Link to="/honeypots" className={more}>All honeypots</Link></div>
            {honeypots.length ? <ul className="divide-y">{honeypots.map((honeypot) => { const health = honeypotHealth(honeypot); return <li key={honeypot.instanceId} className="flex items-center gap-3 py-3 text-sm">
              <StatusDot tone={health.tone} /><Link to={`/honeypots/${encodeURIComponent(honeypot.instanceId)}`} className="min-w-0 flex-1 rounded font-medium [overflow-wrap:anywhere] hover:underline">{honeypot.name}</Link><span className="text-subtle" title={health.detail}>{health.label}</span></li>; })}</ul>
              : <EmptyState title="No honeypots registered" />}</Card>
        </div>
        <Card><div className="mb-3 flex items-baseline justify-between"><CardTitle>Recent alerts</CardTitle><Link to="/alerts" className={more}>All alerts</Link></div>
          {recentAlerts.length ? <ul className="divide-y">{recentAlerts.map((alert) => <li key={alert.alertId} className="flex items-center gap-3 py-3 text-sm">
            <StatusDot tone="warning" /><div className="flex min-w-0 flex-1 flex-wrap items-center justify-between gap-x-4 gap-y-1"><span className="min-w-0 [overflow-wrap:anywhere]"><span className="font-medium">{alert.rule.title}</span>{' '}<span className="text-muted-foreground">from {alert.sourceIp}</span></span><span className="text-subtle"><Time value={alert.detectedAt} /></span></div></li>)}</ul>
            : <EmptyState title="No alerts in this period" />}</Card>
      </div>; }}</QueryView></>;
}
