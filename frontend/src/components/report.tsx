import { ChevronRight } from 'lucide-react';
import type { ReactNode } from 'react';
import type { Check, CheckStatus, Report, StatusCounts } from '@/api/types';
import { visibleText } from './captured';
import { Facts } from './page';
import { assessmentStatus, checkStatus, StatusBadge, StatusDot } from './status';
import { Time } from './time';

const STATUSES = ['Passed', 'Warning', 'Failed', 'Not Assessed'] as const satisfies readonly CheckStatus[];
/** In one line, without the statuses that no check has. */
export const counts = (value: StatusCounts): string => STATUSES.filter((status) => value[status]).map((status) => `${value[status]} ${status === 'Not Assessed' ? 'not assessed' : status.toLowerCase()}`).join(', ') || 'No checks';
/** All four statuses, also when none has a check. */
export function CountList({ value }: { value: StatusCounts }): ReactNode {
  return <dl aria-label="Checks by status" className="flex flex-wrap gap-x-6 gap-y-2 text-sm">{STATUSES.map((status) => <div key={status} className="flex items-center gap-2"><StatusDot tone={value[status] ? checkStatus(status).tone : 'none'} /><dt className="text-muted-foreground">{status}</dt><dd className="font-semibold tabular-nums">{value[status]}</dd></div>)}</dl>;
}

const AREAS: Readonly<Record<string, string>> = { health: 'Health', network: 'Network', configuration: 'Configuration', pipeline: 'Event pipeline' };
export function byArea<T>(items: T[], area: (item: T) => string): Array<[name: string, items: T[]]> {
  const order = Object.keys(AREAS), rank = (key: string): number => order.includes(key) ? order.indexOf(key) : order.length;
  return [...Map.groupBy(items, area)].sort(([a], [b]) => rank(a) - rank(b)).map(([key, group]) => [AREAS[key] ?? key, group]);
}
const count = (checks: Check[]): StatusCounts => Object.fromEntries(STATUSES.map((status) => [status, checks.filter((check) => check.status === status).length])) as StatusCounts;

/** With `compact`, areas where every check passed start closed. */
export function ReportView({ report, compact = false }: { report: Report; compact?: boolean }): ReactNode {
  const unknown = report.checks.filter(({ status }) => status === 'Not Assessed');
  return <div className="space-y-4"><div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm"><StatusBadge {...assessmentStatus(report)} /><span className="text-muted-foreground">{report.completedAt ? <>Completed <Time value={report.completedAt} /></> : 'Not completed'}</span></div>
    <CountList value={report.counts} />
    {unknown.length > 0 && <p className="rounded-md border border-dashed border-muted-foreground px-4 py-3 text-sm font-medium">Not assessed: {unknown.map(({ title }) => title).join(', ')}</p>}
    {report.notes.length > 0 && <ul className="list-disc space-y-1 pl-5 text-sm text-subtle">{report.notes.map((note) => <li key={note}>{visibleText(note)}</li>)}</ul>}
    {byArea(report.checks, (check) => check.category).map(([area, checks]) => <details key={area} open={!compact || checks.some(({ status }) => status !== 'Passed')} className="group/area border-b last:border-0">
      <summary className="flex cursor-pointer items-center gap-3 rounded py-2 text-sm"><ChevronRight className="size-4 shrink-0 text-muted-foreground transition-transform group-open/area:rotate-90" aria-hidden /><h3 className="font-semibold">{area}</h3><span className="text-muted-foreground">{counts(count(checks))}</span></summary>
      <ul className="divide-y pb-2 pl-3">{checks.map((check) => <CheckRow key={check.checkId} check={check} />)}</ul></details>)}</div>;
}
const evidenceValue = (value: Check['evidence'][string]): string => Array.isArray(value) ? value.join(', ') || 'None' : value === null ? 'Not available' : value === true ? 'Yes' : value === false ? 'No' : typeof value === 'object' ? JSON.stringify(value) : String(value);
const evidenceName = (key: string): string => { const words = key.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase(); return words.charAt(0).toUpperCase() + words.slice(1); };
function CheckRow({ check }: { check: Check }): ReactNode {
  // The findings are already listed above the evidence.
  const evidence = Object.entries(check.evidence).filter(([key]) => key !== 'findings');
  return <li><details className="group"><summary className="flex cursor-pointer flex-wrap items-center gap-x-3 gap-y-1 rounded py-3 text-sm">
    <ChevronRight className="size-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-90" aria-hidden />
    <span className="min-w-0 flex-1 basis-56"><span className="font-medium">{check.title}</span><span className="block text-muted-foreground">{check.explanation}</span></span><StatusBadge {...checkStatus(check.status)} /></summary>
    <div className="space-y-3 pb-4 pl-7 text-sm">{check.findings.length > 0 && <ul className="list-disc space-y-1 pl-5">{check.findings.map((finding) => <li key={finding} className="[overflow-wrap:anywhere]">{visibleText(finding)}</li>)}</ul>}
      {check.recommendation && <p><span className="font-medium">Recommendation: </span>{visibleText(check.recommendation)}</p>}
      {evidence.length > 0 && <div className="rounded-md border bg-background px-3"><Facts items={evidence.map(([key, value]) => [evidenceName(key), visibleText(evidenceValue(value))])} /></div>}</div></details></li>;
}
