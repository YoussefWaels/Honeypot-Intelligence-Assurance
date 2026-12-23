import { Printer } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { useActivityReport } from '@/api/queries';
import type { ActivityReport, CheckStatus } from '@/api/types';
import { visibleText } from '@/components/captured';
import { Choice, TestActivityFilter, TestActivityNotice } from '@/components/filters';
import { Logo } from '@/components/logo';
import { PageHeader } from '@/components/page';
import { ErrorState, LoadingState } from '@/components/states';
import { checkStatus, severityName, verdict } from '@/components/status';
import { useZone } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Field, Input } from '@/components/ui/field';
import { eventTypeName, serviceName } from '@/lib/event-types';
import { condition } from '@/lib/rules';
import { formatTime, fromField, periodStart, toField, units, zoneName, type Zone } from '@/lib/time';

const PERIODS = { '24h': 'Last 24 hours', '7d': 'Last 7 days', custom: 'Custom range' } as const,
  MAX_DAYS = 366;
type Range = { from: string; to?: string };
export function ActivityReportPage(): ReactNode {
  const { zone } = useZone(),
    [period, setPeriod] = useState<keyof typeof PERIODS>('7d'),
    [custom, setCustom] = useState<Range | null>(null),
    [includeTestActivity, setTests] = useState(false);
  const range = period === 'custom' ? custom : { from: periodStart(period, Date.now(), zone)! },
    query = useActivityReport({ ...range, includeTestActivity }, range !== null),
    report = query.isError || query.isFetching ? undefined : query.data;
  // Only a complete report can be printed. A failed or unfinished one is never on the page.
  return (
    <>
      <PageHeader
        title="Report"
        subtitle="A summary of events, alerts and assurance results for one period."
        actions={
          <Button
            aria-disabled={!report}
            onClick={() => {
              if (report) window.print();
            }}
          >
            <Printer aria-hidden />
            Print or save as PDF
          </Button>
        }
      />
      <Card className="no-print grid gap-4">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-3">
          <span aria-hidden>Period</span>
          <Choice label="Period" value={period} options={PERIODS} onChange={setPeriod} />
          <TestActivityFilter value={includeTestActivity} onChange={setTests} />
        </div>
        {period === 'custom' && <CustomRange key={zone} zone={zone} current={custom} onApply={setCustom} />}
      </Card>
      {includeTestActivity && (
        <div className="no-print">
          <TestActivityNotice />
        </div>
      )}
      {range === null ? (
        <p className="text-text-muted">Enter a range to create the report.</p>
      ) : query.isError ? (
        <Card className="no-print">
          <ErrorState
            error={query.error}
            onRetry={() => {
              void query.refetch();
            }}
          />
        </Card>
      ) : report ? (
        <Paper report={report} zone={zone} />
      ) : (
        <LoadingState label="Creating the report" className="no-print mx-auto h-[60rem] max-w-[900px]" />
      )}
    </>
  );
}
function CustomRange({
  zone,
  current,
  onApply,
}: {
  zone: Zone;
  current: Range | null;
  onApply: (range: Range) => void;
}): ReactNode {
  const [from, setFrom] = useState(toField(current?.from ?? periodStart('7d', Date.now(), zone), zone)),
    [to, setTo] = useState(toField(current?.to, zone)),
    [error, setError] = useState<string | null>(null),
    name = zone === 'utc' ? 'UTC' : 'local time';
  const apply = (): void => {
    const start = fromField(from, zone),
      end = fromField(to, zone),
      last = end ? Date.parse(end) : Date.now();
    if (!start) {
      setError('Enter a start.');
      return;
    }
    if (Date.parse(start) >= last) {
      setError('The start must be before the end.');
      return;
    }
    if (last - Date.parse(start) > MAX_DAYS * 86_400_000) {
      setError(`A report covers at most ${MAX_DAYS} days.`);
      return;
    }
    setError(null);
    onApply({ from: start, ...(end && { to: end }) });
  };
  return (
    <form
      noValidate
      className="flex flex-wrap items-end gap-3"
      onSubmit={(event) => {
        event.preventDefault();
        apply();
      }}
    >
      <Field label={`From (${name})`} className="w-56">
        <Input
          type="datetime-local"
          value={from}
          max="9999-12-31T23:59"
          aria-invalid={error !== null}
          onChange={(event) => {
            setFrom(event.target.value);
          }}
        />
      </Field>
      <Field label={`To (${name}), empty for now`} className="w-56">
        <Input
          type="datetime-local"
          value={to}
          max="9999-12-31T23:59"
          aria-invalid={error !== null}
          onChange={(event) => {
            setTo(event.target.value);
          }}
        />
      </Field>
      <Button type="submit" variant="outline">
        Apply range
      </Button>
      {error && (
        <p role="alert" className="w-full text-sm text-failed">
          {error}
        </p>
      )}
    </form>
  );
}

const STATUSES = ['Passed', 'Warning', 'Failed', 'Not Assessed'] as const satisfies readonly CheckStatus[];
/** Two sentences that say only what the numbers below show. */
export function summarize({ totals, assurance }: Pick<ActivityReport, 'totals' | 'assurance'>): string {
  const events = totals.events
    ? `The honeypots recorded ${units(totals.events, 'event')} from ${units(totals.uniqueSourceIps, 'source IP')}, and ${totals.alerts ? units(totals.alerts, 'alert') : 'no alerts'} ${totals.alerts === 1 ? 'was' : 'were'} raised.`
    : `No events were recorded in this period, and ${totals.alerts ? `${units(totals.alerts, 'alert')} ${totals.alerts === 1 ? 'was' : 'were'}` : 'no alerts were'} raised.`;
  const assessed = assurance.flatMap(({ name, assessment }) =>
      assessment ? [{ name, counts: assessment.counts, overallResult: assessment.overallResult }] : [],
    ),
    without = assurance.filter(({ assessment }) => !assessment).map(({ name }) => name),
    sum = (status: CheckStatus): number => assessed.reduce((total, { counts }) => total + counts[status], 0);
  if (!assurance.length) return `${events} No honeypot is registered.`;
  if (!assessed.length)
    return `${events} No assessment was finished in this period, so it is not known whether the honeypots worked.`;
  const failed = sum('Failed'),
    open = sum('Warning') + sum('Not Assessed'),
    missing = without.length ? `, and ${without.join(' and ')} had no assessment` : '';
  return `${events} ${
    failed
      ? `${units(failed, 'assurance check')} failed on ${assessed
          .filter(({ counts }) => counts.Failed)
          .map(({ name }) => name)
          .join(' and ')}`
      : open
        ? `No assurance check failed, but ${units(open, 'check')} gave a warning or could not be assessed`
        : assessed.some(({ overallResult }) => overallResult !== 'Passed')
          ? 'No assurance check failed, but not every expected check was done'
          : `${assessed.map(({ name }) => name).join(' and ')} passed every assurance check`
  }${missing}.`;
}
type Cell = ReactNode;
function PaperTable({
  label,
  columns,
  rows,
}: {
  label: string;
  columns: Array<[string, right?: boolean]>;
  rows: Cell[][];
}): ReactNode {
  return (
    <div
      tabIndex={0}
      role="region"
      aria-label={label}
      className="relative overflow-x-auto focus-visible:outline-[#12242a] print:overflow-visible"
    >
      <table className="w-full border-separate border-spacing-0 text-sm tabular-nums">
        <thead>
          <tr>
            {columns.map(([name, right]) => (
              <th
                key={name}
                scope="col"
                className={`border-b border-[#12242a] py-1.5 pr-3 align-bottom font-semibold last:pr-0 ${right ? 'text-right' : 'text-left'}`}
              >
                {name}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={index}>
              {row.map((cell, column) => (
                <td
                  key={column}
                  className={`border-b border-[#d5dedd] py-1.5 pr-3 align-top last:pr-0 ${columns[column]![1] ? 'text-right' : 'text-left'}`}
                >
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
const muted = 'text-[#4a5f64]',
  wrap = '[overflow-wrap:anywhere]';
const Heading = ({ children }: { children: ReactNode }): ReactNode => (
  <h3 className="mt-8 mb-3 text-lg font-[650]">{children}</h3>
);
function Paper({ report, zone }: { report: ActivityReport; zone: Zone }): ReactNode {
  const { totals, alerts, alertsByRule, rules, assurance } = report,
    time = (iso: string | null): string => (iso ? formatTime(iso, zone) : 'Not available'),
    name = (instanceId: string): string => assurance.find((one) => one.instanceId === instanceId)?.name ?? instanceId;
  const needed = (key: string): string =>
      [...new Set(alerts.filter((alert) => alert.rule.key === key).map((alert) => condition(alert.rule)))].join('; '),
    off = rules.filter(({ enabled }) => !enabled),
    findings = assurance.flatMap(
      ({ name: honeypot, assessment }) => assessment?.findings.map((finding) => ({ ...finding, honeypot })) ?? [],
    );
  return (
    <article
      aria-label="Honeypot activity report"
      className="mx-auto w-full max-w-[900px] rounded-[4px] bg-white p-[clamp(20px,4vw,52px)] text-[#12242a] print:max-w-none print:p-0"
    >
      <header className="flex flex-wrap items-start justify-between gap-x-8 gap-y-4 border-b-2 border-[#12242a] pb-[22px]">
        <div>
          <p className="flex items-center gap-2.5">
            <Logo color="#a86f00" />
            <span className="font-display text-xl font-bold">HIA</span>
          </p>
          <h2 className="mt-[18px] font-display text-[30px] leading-[1.15] font-[650]">Honeypot activity report</h2>
        </div>
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-sm">
          {[
            ['From', time(report.from)],
            ['To', time(report.to)],
            ['Generated', time(report.generatedAt)],
            ['Times shown in', zone === 'utc' ? 'UTC' : `Local time, ${zoneName(zone)}`],
            ['Test activity', report.includesTestActivity ? 'Included' : 'Left out'],
          ].map(([term, value]) => (
            <div key={term} className="contents">
              <dt className={muted}>{term}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
      </header>
      <p className="mt-6 max-w-[62ch] text-lg">{summarize(report)}</p>
      <Heading>Events</Heading>
      <dl className="keep-together grid grid-cols-[repeat(auto-fit,minmax(130px,1fr))] gap-4">
        {(
          [
            ['Events', totals.events],
            ['Source IPs', totals.uniqueSourceIps],
            ['Failed logins', totals.failedLogins],
            ['Alerts', totals.alerts],
          ] as const
        ).map(([label, value]) => (
          <div key={label} className="flex flex-col-reverse">
            <dt className={muted}>{label}</dt>
            <dd className="font-display text-[32px] leading-[1.1] font-[650]">{value.toLocaleString()}</dd>
          </div>
        ))}
      </dl>
      {totals.events > 0 && (
        <div className="mt-5 grid grid-cols-[repeat(auto-fit,minmax(min(100%,280px),1fr))] items-start gap-x-10 gap-y-5">
          <PaperTable
            label="Events by type"
            columns={[['Event type'], ['Events', true]]}
            rows={report.eventTypes.map(({ value, count }) => [
              <span className={wrap}>{value === null ? 'Not available' : eventTypeName(value)}</span>,
              count.toLocaleString(),
            ])}
          />
          <PaperTable
            label="Events by honeypot and service"
            columns={[['Honeypot and service'], ['Events', true]]}
            rows={report.services.map(({ instanceId, service, count }) => [
              <span className={wrap}>
                {name(instanceId)}, {service === null ? 'service not available' : serviceName(service)}
              </span>,
              count.toLocaleString(),
            ])}
          />
        </div>
      )}
      {totals.events > 0 && report.eventTypesTruncated && (
        <p className="mt-2.5 font-semibold">
          Only the {report.eventTypes.length} most frequent event types are listed.
        </p>
      )}
      {totals.events > 0 && report.servicesTruncated && (
        <p className="mt-2.5 font-semibold">
          Only the first {report.services.length} honeypot and service pairs are listed.
        </p>
      )}
      <Heading>Alerts</Heading>
      {alerts.length ? (
        <>
          <PaperTable
            label="Alerts by rule"
            columns={[['Rule'], ['Severity'], ['What it needed'], ['Alerts', true]]}
            rows={alertsByRule.map(({ key, title, severity, count }) => [
              title,
              severityName(severity),
              needed(key) || 'See the alert',
              count.toLocaleString(),
            ])}
          />
          <div className="mt-5" />
          <PaperTable
            label="Alerts in this period"
            columns={[['Severity'], ['Time'], ['Rule'], ['Source IP'], ['Honeypot'], ['Events', true]]}
            rows={alerts.map((alert) => [
              `${severityName(alert.severity)}${alert.includesTestActivity ? ' (test)' : ''}`,
              time(alert.detectedAt),
              alert.rule.title,
              alert.sourceIp,
              name(alert.instanceId),
              `${alert.matches.countIsMinimum ? 'at least ' : ''}${alert.matches.count.toLocaleString()}`,
            ])}
          />
          {totals.alerts > alerts.length && (
            <p className="mt-2.5 font-semibold">
              Only the latest {alerts.length} of {totals.alerts.toLocaleString()} alerts are listed.
            </p>
          )}
        </>
      ) : (
        <p>No activity met a detection rule in this period.</p>
      )}
      <p className={`mt-2.5 ${muted}`}>
        Rules when this report was created:{' '}
        {off.length
          ? `${rules.length - off.length} of ${rules.length} were switched on. Switched off: ${off.map(({ title }) => title).join(', ')}`
          : `all ${rules.length} were switched on`}
        .
      </p>
      <Heading>Honeypot assurance</Heading>
      {assurance.length ? (
        <PaperTable
          label="Assurance results"
          columns={[
            ['Honeypot'],
            ['Result'],
            ['Assessed'],
            ['Passed', true],
            ['Warning', true],
            ['Failed', true],
            ['Not assessed', true],
          ]}
          rows={assurance.map(({ name: honeypot, assessment }) =>
            assessment
              ? [
                  honeypot,
                  verdict({ state: 'completed', overallResult: assessment.overallResult }).label,
                  time(assessment.completedAt),
                  ...STATUSES.map((status) => assessment.counts[status]),
                ]
              : [honeypot, 'No assessment in this period', '', '', '', '', ''],
          )}
        />
      ) : (
        <p>No honeypot is registered.</p>
      )}
      {findings.map(({ checkId, honeypot, title, status, findings: found, recommendation }) => (
        <div key={`${honeypot} ${checkId}`} className={`keep-together mt-3.5 ${wrap}`}>
          <p className="font-semibold">
            {honeypot}, {title}: {checkStatus(status).label}
          </p>
          {found.length ? found.map((text) => <p key={text}>{visibleText(text)}</p>) : <p>No evidence was recorded.</p>}
          {recommendation && <p className={muted}>What to do: {visibleText(recommendation)}</p>}
        </div>
      ))}
      <Heading>Limits of this report</Heading>
      <p className="max-w-[70ch]">
        A period without events does not prove that nothing happened. Passwords and other captured secrets are left out.
        A source IP does not identify a person.
      </p>
    </article>
  );
}
