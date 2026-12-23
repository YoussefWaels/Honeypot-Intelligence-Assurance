import { ChevronRight } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { flushSync } from 'react-dom';
import { Link, useSearchParams } from 'react-router';
import { useAssessments, useHoneypots, useLatestReport, useLatestReports } from '@/api/queries';
import type { AssessmentSummary, Honeypot, Report } from '@/api/types';
import { RequestAssessment } from '@/components/assessment-request';
import { CheckComb, cellsOf } from '@/components/check-comb';
import { FilterBar, HoneypotFilter } from '@/components/filters';
import { Mark } from '@/components/honeypot';
import { PageHeader, Tabs } from '@/components/page';
import { byArea, CheckEvidence, CountList, Notes } from '@/components/report';
import { EmptyState, QueryView } from '@/components/states';
import { checkStatus, StatusBadge, StatusIcon, StatusText, verdict } from '@/components/status';
import { Time } from '@/components/time';
import { Card, CardTitle, DisplayTitle } from '@/components/ui/card';
import type { CheckCell } from '@/lib/checks';
import { units } from '@/lib/time';
import { cn } from '@/lib/utils';

export const reportPath = (assessmentId: string): string => `/assurance/reports/${encodeURIComponent(assessmentId)}`;
export const comparePath = (first: string, second: string): string =>
  `/assurance/compare?${new URLSearchParams({ first, second })}`;
export const historyPath = (instanceId: string): string => `/assurance/history/${encodeURIComponent(instanceId)}`;
export const AssuranceTabs = (): ReactNode => (
  <Tabs
    label="Assurance pages"
    items={[
      { to: '/assurance', text: 'Latest', end: true },
      { to: '/assurance/history', text: 'History' },
      { to: '/assurance/compare', text: 'Compare' },
    ]}
  />
);

/** The result of all honeypots together. It says that everything passed only if every honeypot has a finished assessment in which every check passed. */
function headline(honeypots: Honeypot[] | undefined): string {
  if (!honeypots?.length) return 'Assurance';
  const counts = honeypots.map(({ latestAssessment }) =>
      latestAssessment?.state === 'completed' ? latestAssessment.counts : null,
    ),
    sum = (status: 'Failed' | 'Warning' | 'Not Assessed'): number =>
      counts.reduce((total, value) => total + (value?.[status] ?? 0), 0);
  const failed = sum('Failed'),
    open = sum('Warning') + sum('Not Assessed'),
    missing = honeypots.filter((_, index) => !counts[index]);
  if (failed)
    return `${units(failed, 'check')} failed on ${honeypots
      .filter((_, index) => counts[index]?.Failed)
      .map(({ name }) => name)
      .join(' and ')}`;
  if (missing.length === honeypots.length) return 'No honeypot has been assessed yet';
  if (missing.length)
    return `${missing.map(({ name }) => name).join(' and ')} ${missing.length === 1 ? 'has' : 'have'} not been assessed`;
  return open
    ? `Nothing failed, but ${units(open, 'check')} ${open === 1 ? 'needs' : 'need'} a look`
    : 'Every check passed';
}
export function AssurancePage(): ReactNode {
  const [address, setAddress] = useSearchParams(),
    instanceId = address.get('honeypot') ?? '',
    query = useHoneypots(),
    all = query.data?.items ?? [],
    shown = all.filter((honeypot) => !instanceId || honeypot.instanceId === instanceId);
  const [picked, setPicked] = useState<string | null | undefined>(undefined);
  const pick = (checkId: string): void => {
    // Drawn first, so the check scrolls to where it is once another one has closed.
    flushSync(() => {
      setPicked(checkId);
    });
    const row = document.querySelector<HTMLElement>(`[data-check="${CSS.escape(checkId)}"]`);
    row?.focus({ preventScroll: true });
    row?.scrollIntoView?.({ block: 'center' });
  };
  return (
    <>
      <PageHeader
        title={headline(query.isError ? undefined : query.data && shown)}
        name="Assurance"
        subtitle="15 checks for each honeypot show whether it is running, isolated and really recording. These are the latest completed assessments."
      />
      <div className="flex flex-wrap items-end justify-between gap-x-5 gap-y-3">
        <AssuranceTabs />
        {all.length > 1 && (
          <FilterBar>
            <div className="flex w-64">
              <HoneypotFilter
                value={instanceId}
                onChange={(value) => {
                  setPicked(undefined);
                  setAddress(value ? { honeypot: value } : {});
                }}
              />
            </div>
          </FilterBar>
        )}
      </div>
      <QueryView query={query} loading="h-80">
        {() =>
          shown.length ? (
            <>
              <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,420px),1fr))] gap-5">
                {shown.map((honeypot) => (
                  <Latest key={honeypot.instanceId} honeypot={honeypot} onPick={pick} />
                ))}
              </div>
              <AllChecks
                key={instanceId}
                honeypots={shown}
                picked={picked === undefined ? (address.get('check') ?? undefined) : picked}
                onPick={setPicked}
              />
            </>
          ) : (
            <Card>
              <EmptyState title={all.length ? 'No honeypot matches' : 'No honeypots registered'}>
                {all.length > 0 && 'Choose another honeypot.'}
              </EmptyState>
            </Card>
          )
        }
      </QueryView>
    </>
  );
}
function Latest({
  honeypot: { instanceId, name, status, statusAsOf },
  onPick,
}: {
  honeypot: Honeypot;
  onPick: (checkId: string) => void;
}): ReactNode {
  const query = useLatestReport(instanceId),
    report = query.data?.report ?? null;
  return (
    <Card aria-label={name} className="flex flex-col gap-[18px]">
      <div className="flex items-center justify-between gap-3">
        <DisplayTitle>
          <Link to={`/honeypots/${encodeURIComponent(instanceId)}`} className="rounded hover:underline">
            {name}
          </Link>
        </DisplayTitle>
        {query.data && !query.isError && <StatusBadge {...verdict(report)} />}
      </div>
      {status === 'stopped' && (
        <p className="flex items-start gap-2.5">
          <StatusIcon tone="unknown" className="mt-0.5 size-4.5" />
          <span>
            Stopped since <Time value={statusAsOf} short />. The results below may be from before that.
          </span>
        </p>
      )}
      <QueryView query={query} loading="h-48">
        {() => (
          <>
            <div className="flex flex-wrap items-center gap-x-7 gap-y-5">
              <CheckComb
                name={name}
                cells={cellsOf(report)}
                onPick={onPick}
                className="max-w-[270px] flex-[1_1_230px]"
              />
              {report && <CountList value={report.counts} className="flex-[1_1_130px]" />}
            </div>
            {report ? (
              <div className="grid gap-1 text-sm text-text-muted">
                <p>
                  Assessed <Time value={report.completedAt} short />.
                </p>
                <p className="flex flex-wrap items-baseline gap-x-5 gap-y-1">
                  <Link to={reportPath(report.assessmentId)} aria-label={`Full report of ${name}`} className="link">
                    Full report
                  </Link>
                  <ComparePrevious assessment={report} name={name} />
                  <Link to={historyPath(instanceId)} aria-label={`History of ${name}`} className="link">
                    History
                  </Link>
                </p>
              </div>
            ) : (
              <EmptyState title="No completed assessment">
                The state of this honeypot is unknown until an assessment is completed.
              </EmptyState>
            )}
          </>
        )}
      </QueryView>
      <div className="mt-auto border-t pt-[18px]">
        <RequestAssessment instanceId={instanceId} name={name} latest={query.data?.report} />
      </div>
    </Card>
  );
}
/** Every check once, with the honeypots side by side. */
function AllChecks({
  honeypots,
  picked,
  onPick,
}: {
  honeypots: Honeypot[];
  picked: string | null | undefined;
  onPick: (checkId: string | null) => void;
}): ReactNode {
  const reports = useLatestReports(honeypots.map(({ instanceId }) => instanceId)),
    known = honeypots.map((honeypot, index) => ({ honeypot, query: reports[index]! }));
  if (known.some(({ query }) => query.isError) || known.some(({ query }) => !query.data)) return null;
  const sides = known.map(({ honeypot, query }) => {
    const report: Report | null = query.data!.report;
    return { honeypot, report, cells: new Map(cellsOf(report).map((cell) => [cell.checkId, cell])) };
  });
  if (sides.every(({ report }) => !report)) return null;
  const rows = [
      ...new Map(sides.flatMap(({ cells }) => [...cells.values()]).map((cell) => [cell.checkId, cell])).values(),
    ],
    failed = rows.find(({ checkId }) => sides.some(({ cells }) => cells.get(checkId)?.status === 'Failed')),
    open = picked === undefined ? failed?.checkId : picked;
  const columns = { '--columns': `minmax(0,1.6fr) repeat(${sides.length}, minmax(0,1fr)) 20px` } as React.CSSProperties,
    line = 'grid items-center gap-3 px-5 text-left grid-cols-2 nav:grid-cols-(--columns)';
  const status = (cell: CheckCell | undefined): ReactNode =>
    cell ? <StatusText {...checkStatus(cell.status)} /> : <span className="text-text-muted">No such check</span>;
  return (
    <Card className="overflow-hidden p-0" style={columns}>
      <div className={cn(line, 'pt-[18px] pb-3 font-semibold')}>
        <CardTitle className="max-nav:col-span-2">All checks</CardTitle>
        {sides.map(({ honeypot }) => (
          <span key={honeypot.instanceId} className="flex min-w-0 items-center gap-2">
            <Mark type={honeypot.honeypotType} />
            <span className="min-w-0 truncate" title={honeypot.name}>
              {honeypot.name}
            </span>
          </span>
        ))}
      </div>
      {byArea(rows, ({ area }) => area).map(([area, checks]) => (
        <section key={area}>
          <h3 className="px-5 pt-[18px] pb-2 text-sm font-medium text-text-muted">{area}</h3>
          {checks.map(({ checkId, title }) => {
            const shown = checkId === open;
            return (
              <div key={checkId} className="border-t">
                <button
                  type="button"
                  data-check={checkId}
                  aria-expanded={shown}
                  onClick={() => {
                    onPick(shown ? null : checkId);
                  }}
                  className={cn(
                    line,
                    'min-h-[46px] w-full py-[9px] hover:bg-panel-hover focus-visible:-outline-offset-2',
                  )}
                >
                  <span className="font-[550] max-nav:col-span-2">{title}</span>
                  {sides.map(({ honeypot, cells }) => (
                    <span key={honeypot.instanceId} className="flex min-w-0">
                      <span className="sr-only">{honeypot.name}: </span>
                      {status(cells.get(checkId))}
                    </span>
                  ))}
                  <ChevronRight
                    aria-hidden
                    className={cn('size-4 text-text-muted max-nav:hidden', shown && 'rotate-90')}
                  />
                </button>
                {shown && (
                  <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,320px),1fr))] gap-x-8 gap-y-5 bg-panel-sunken px-5 py-[18px]">
                    {sides.map(({ honeypot, cells }) => {
                      const cell = cells.get(checkId);
                      return (
                        <div key={honeypot.instanceId} className="min-w-0">
                          <p className="mb-2 flex flex-wrap items-center gap-x-2 font-semibold">
                            {honeypot.name}: {status(cell)}
                          </p>
                          {cell?.check ? (
                            <CheckEvidence check={cell.check} />
                          ) : (
                            <p className="text-text-muted">
                              The latest assessment of this honeypot has no result for this check.
                            </p>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </section>
      ))}
      <div className="border-t px-5 py-4 text-sm">
        <Notes notes={[...new Set(sides.flatMap(({ report }) => report?.notes ?? []))]} />
      </div>
    </Card>
  );
}
/** Shown only if there is an earlier completed assessment. Looked up in the background, because a finished assessment triggers it. */
export function ComparePrevious({
  assessment,
  name,
}: {
  assessment: AssessmentSummary & { instanceId: string };
  name: string;
}): ReactNode {
  const { data, isPlaceholderData } = useAssessments(
      assessment.instanceId,
      { limit: 20, before: assessment.assessmentId },
      true,
    ),
    previous = data?.items.find(({ state }) => state === 'completed');
  return (
    previous &&
    !isPlaceholderData && (
      <Link
        to={comparePath(previous.assessmentId, assessment.assessmentId)}
        aria-label={`Compare with previous assessment of ${name}`}
        className="link"
      >
        Compare with previous
      </Link>
    )
  );
}
