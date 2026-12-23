import { ChevronRight } from 'lucide-react';
import type { ReactNode } from 'react';
import type { Check, CheckStatus, Report, StatusCounts } from '@/api/types';
import { cn } from '@/lib/utils';
import { visibleText } from './captured';
import { Facts } from './page';
import { areaOf, AREA_NAMES } from '@/lib/checks';
import { CheckComb, cellsOf } from './check-comb';
import { checkStatus, StatusBadge, StatusIcon, StatusText, verdict } from './status';
import { Time } from './time';

const STATUSES = ['Passed', 'Warning', 'Failed', 'Not Assessed'] as const satisfies readonly CheckStatus[];
/** In one line, without the statuses that no check has. */
export const counts = (value: StatusCounts): string =>
  STATUSES.filter((status) => value[status])
    .map((status) => `${value[status]} ${status === 'Not Assessed' ? 'not assessed' : status.toLowerCase()}`)
    .join(', ') || 'No checks';
/** All four statuses, also when none has a check. */
export function CountList({ value, className }: { value: StatusCounts; className?: string }): ReactNode {
  return (
    <dl aria-label="Checks by status" className={cn('grid gap-[9px]', className)}>
      {STATUSES.map((status) => {
        const { tone, label } = checkStatus(status);
        return (
          <div key={status} className="grid grid-cols-[18px_1fr_auto] items-center gap-2">
            <StatusIcon tone={tone} className="size-4.5" />
            <dt>{label}</dt>
            <dd className="font-semibold tabular-nums">{value[status]}</dd>
          </div>
        );
      })}
    </dl>
  );
}
/** In the order of the honeycomb's columns. */
export function byArea<T>(items: T[], area: (item: T) => string): Array<[name: string, items: T[]]> {
  const rank = (name: string): number => (AREA_NAMES.includes(name) ? AREA_NAMES.indexOf(name) : AREA_NAMES.length);
  return [...Map.groupBy(items, area)].sort(([a], [b]) => rank(a) - rank(b));
}
const count = (checks: Check[]): StatusCounts =>
  Object.fromEntries(
    STATUSES.map((status) => [status, checks.filter((check) => check.status === status).length]),
  ) as StatusCounts;

export function Notes({ notes }: { notes: string[] }): ReactNode {
  return (
    notes.length > 0 && (
      <ul className="list-disc space-y-1 pl-5 text-text-muted">
        {notes.map((note) => (
          <li key={note}>{visibleText(note)}</li>
        ))}
      </ul>
    )
  );
}
/** One assessment of one honeypot, with every check. */
export function ReportView({ report }: { report: Report }): ReactNode {
  const unknown = report.checks.filter(({ status }) => status === 'Not Assessed');
  return (
    <div className="grid gap-5">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <StatusBadge {...verdict(report)} />
        <span className="text-text-muted">
          {report.completedAt ? (
            <>
              Completed <Time value={report.completedAt} />
            </>
          ) : (
            'Not completed'
          )}
        </span>
      </div>
      <div className="flex flex-wrap items-center gap-x-10 gap-y-5">
        <CheckComb name={report.instance.name} cells={cellsOf(report)} className="max-w-[270px] flex-[1_1_230px]" />
        <CountList value={report.counts} className="max-w-64 flex-[1_1_130px]" />
      </div>
      {unknown.length > 0 && (
        <p className="rounded-[10px] border border-dashed border-unknown-line px-4 py-3">
          Not assessed: {unknown.map(({ title }) => title).join(', ')}
        </p>
      )}
      <Notes notes={report.notes} />
      {byArea(report.checks, areaOf).map(([area, checks]) => (
        <section key={area}>
          <h3 className="flex flex-wrap items-baseline gap-x-3 pb-2 text-sm font-medium text-text-muted">
            {area}
            <span className="font-normal">{counts(count(checks))}</span>
          </h3>
          <ul className="divide-y border-y">
            {checks.map((check) => (
              <CheckRow key={check.checkId} check={check} />
            ))}
          </ul>
        </section>
      ))}
    </div>
  );
}
const evidenceValue = (value: Check['evidence'][string]): string =>
  Array.isArray(value)
    ? value.join(', ') || 'None'
    : value === null
      ? 'Not available'
      : value === true
        ? 'Yes'
        : value === false
          ? 'No'
          : typeof value === 'object'
            ? JSON.stringify(value)
            : String(value);
const evidenceName = (key: string): string => {
  const words = key.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
};
/** What was found, what to do, and the values that were read. */
export function CheckEvidence({ check }: { check: Check }): ReactNode {
  // The findings are already listed above the evidence.
  const evidence = Object.entries(check.evidence).filter(([key]) => key !== 'findings');
  return (
    <div className="grid gap-3">
      <p className="text-text-muted">{check.explanation}</p>
      {check.findings.length > 0 && (
        <ul className="list-disc space-y-1 pl-5">
          {check.findings.map((finding) => (
            <li key={finding} className="[overflow-wrap:anywhere]">
              {visibleText(finding)}
            </li>
          ))}
        </ul>
      )}
      {evidence.length > 0 && (
        <div>
          <p className="text-text-muted">Evidence</p>
          <Facts items={evidence.map(([key, value]) => [evidenceName(key), visibleText(evidenceValue(value))])} />
        </div>
      )}
      <div>
        <p className="text-text-muted">What to do</p>
        <p className="[overflow-wrap:anywhere]">
          {check.recommendation
            ? visibleText(check.recommendation)
            : check.status === 'Passed'
              ? 'Nothing to do.'
              : 'No recommendation was recorded.'}
        </p>
      </div>
    </div>
  );
}
function CheckRow({ check }: { check: Check }): ReactNode {
  return (
    <li>
      <details className="group" open={check.status === 'Failed'}>
        <summary className="flex min-h-11 cursor-pointer flex-wrap items-center gap-x-3 gap-y-1 rounded py-2 hover:bg-panel-hover">
          <ChevronRight
            className="size-4 shrink-0 text-text-muted transition-transform group-open:rotate-90"
            aria-hidden
          />
          <span className="min-w-0 flex-1 basis-56 font-[550]">{check.title}</span>
          <StatusText {...checkStatus(check.status)} className="pr-2" />
        </summary>
        <div className="mb-3 rounded-control bg-panel-sunken p-5">
          <CheckEvidence check={check} />
        </div>
      </details>
    </li>
  );
}
