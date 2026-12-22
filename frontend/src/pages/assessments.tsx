import { useState, type ReactNode } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router';
import { ApiError } from '@/api/client';
import { useAssessments, useComparison, useHoneypotName, useReport } from '@/api/queries';
import type { AssessmentSummary, Check, CheckComparison } from '@/api/types';
import { visibleText } from '@/components/captured';
import { DataTable, Pagination, useCursor, type Column } from '@/components/data-table';
import { Choice } from '@/components/filters';
import { Facts, PageHeader } from '@/components/page';
import { byArea, CountList, counts, ReportView } from '@/components/report';
import { EmptyState, LoadingState, QueryView } from '@/components/states';
import { assessmentStatus, checkStatus, StatusBadge } from '@/components/status';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Card, CardTitle } from '@/components/ui/card';
import { cn } from '@/lib/utils';
import { comparePath, ComparePrevious, historyPath, reportPath } from './assurance';

const link = 'rounded font-medium text-accent-foreground hover:underline';
function Back({ instanceId }: { instanceId?: string }): ReactNode {
  const name = useHoneypotName();
  return <nav aria-label="Breadcrumb" className="flex flex-wrap gap-x-5 text-sm"><Link to="/assurance" className="rounded text-accent-foreground hover:underline">Assurance</Link>{instanceId && <Link to={historyPath(instanceId)} className="rounded text-accent-foreground hover:underline">History of {name(instanceId)}</Link>}</nav>;
}
const missing = (error: unknown): boolean => error instanceof ApiError && [400, 404].includes(error.status);

export function HistoryPage(): ReactNode {
  const { instanceId = '' } = useParams(), name = useHoneypotName()(instanceId), pages = useCursor(instanceId), query = useAssessments(instanceId, { limit: 20, before: pages.cursor }), [chosen, setChosen] = useState<string[]>([]), navigate = useNavigate();
  if (missing(query.error)) return <><Back /><PageHeader key="missing" title="Honeypot not found" subtitle="No honeypot has this address." /></>;
  const toggle = (id: string): void => { setChosen(chosen.includes(id) ? chosen.filter((other) => other !== id) : [...chosen, id]); };
  const columns: Column<AssessmentSummary>[] = [
    { header: 'Compare', cell: ({ assessmentId, startedAt, state }) => state === 'completed' ? <input type="checkbox" className="size-4 accent-primary" aria-label={`Compare the assessment started ${startedAt}`} checked={chosen.includes(assessmentId)} disabled={chosen.length === 2 && !chosen.includes(assessmentId)} onChange={() => { toggle(assessmentId); }} /> : <span className="text-muted-foreground">No result</span> },
    { header: 'Started', cell: ({ startedAt }) => <Time value={startedAt} /> },
    { header: 'Result', cell: (assessment) => <StatusBadge {...assessmentStatus(assessment)} /> },
    { header: 'Checks', cell: (assessment) => counts(assessment.counts), className: 'w-full min-w-44' },
    { header: 'Completed', cell: ({ completedAt }) => completedAt ? <Time value={completedAt} /> : 'Not completed', className: 'whitespace-nowrap' },
    { header: 'Report', cell: ({ assessmentId, startedAt }) => <Link to={reportPath(assessmentId)} aria-label={`View the report of the assessment started ${startedAt}`} className={link}>View</Link> },
  ];
  return <><Back /><PageHeader title="Assessment history" subtitle={`${name}, newest first`} />
    <Card aria-busy={query.isPlaceholderData}><QueryView query={query}>{({ items, nextBefore }) => items.length || pages.page > 1 ? <>
      <div className="mb-3 flex flex-wrap items-center gap-3 text-sm text-subtle"><Button variant="outline" size="sm" disabled={chosen.length !== 2} onClick={() => { void navigate(comparePath(chosen[0]!, chosen[1]!)); }}>Compare selected</Button><span role="status">{chosen.length === 2 ? '2 selected' : `Select 2 completed assessments to compare. ${chosen.length} selected.`}</span>{chosen.length > 0 && <Button variant="ghost" size="sm" onClick={() => { setChosen([]); }}>Clear selection</Button>}</div>
      <DataTable label="Assessments" columns={columns} rows={items} rowKey={({ assessmentId }) => assessmentId} /><Pagination pages={pages} nextCursor={nextBefore} busy={query.isPlaceholderData} /></>
      : <EmptyState title="No assessments yet">This honeypot has not been assessed.</EmptyState>}</QueryView></Card></>;
}

export function ReportPage(): ReactNode {
  const { assessmentId = '' } = useParams(), query = useReport(assessmentId);
  if (missing(query.error)) return <><Back /><PageHeader key="missing" title="Report not found" subtitle="No assessment has this address." /></>;
  if (!query.data || query.isError) return <><Back /><PageHeader key="waiting" title="Assessment report" /><Card>{query.isError ? <QueryView query={query}>{() => null}</QueryView> : <LoadingState />}</Card></>;
  const report = query.data, { instance } = report;
  return <><Back instanceId={instance.instanceId} /><PageHeader key="loaded" title="Assessment report" subtitle={instance.name} />
    <Card><div className="mb-2 flex flex-wrap items-baseline justify-between gap-3"><CardTitle>Assessment</CardTitle>{report.state === 'completed' && <ComparePrevious assessment={report} name={instance.name} />}</div><Facts items={[
      ['Honeypot', `${instance.name} (${instance.instanceId}, ${instance.honeypotType})`], ['Started', <Time value={report.startedAt} both />], ['Completed', report.completedAt ? <Time value={report.completedAt} both /> : `No, ${report.state}`], ['Assessment ID', report.assessmentId]]} /></Card>
    <Card><CardTitle className="mb-3">Results</CardTitle><ReportView report={report} /></Card></>;
}

export function ComparisonPage(): ReactNode {
  const [address, setAddress] = useSearchParams(), first = address.get('first') ?? '', second = address.get('second') ?? '', all = address.get('show') === 'all', query = useComparison(first, second);
  if (missing(query.error)) return <><Back /><PageHeader key="missing" title="Comparison not available" subtitle="Choose two completed assessments of the same honeypot from its history." /></>;
  if (!query.data || query.isError) return <><Back /><PageHeader key="waiting" title="Compare assessments" /><Card>{query.isError ? <QueryView query={query}>{() => null}</QueryView> : <LoadingState />}</Card></>;
  const { instanceId, earlier, later, checks } = query.data, changed = checks.filter(isChanged), shown = all ? checks : changed;
  return <><Back instanceId={instanceId} /><PageHeader key="loaded" title="Compare assessments" subtitle={<Name instanceId={instanceId} />} />
    <div className="grid gap-4 sm:grid-cols-2">{([['Earlier', earlier], ['Later', later]] as const).map(([label, assessment]) => <Card key={label}><div className="mb-3 flex items-baseline justify-between gap-3"><CardTitle>{label}</CardTitle><Link to={reportPath(assessment.assessmentId)} aria-label={`Full report of the ${label.toLowerCase()} assessment`} className={cn(link, 'text-sm')}>Full report</Link></div>
      <p className="mb-3 flex flex-wrap items-center gap-3 text-sm text-subtle"><StatusBadge {...assessmentStatus(assessment)} /><Time value={assessment.startedAt} /></p><CountList value={assessment.counts} /></Card>)}</div>
    <Card><div className="mb-3 flex flex-wrap items-center justify-between gap-3"><p role="status" className="text-sm font-semibold">{changed.length === 0 ? 'No check changed' : `${changed.length} of ${checks.length} checks changed`}</p>
      <Choice label="Show" value={all ? 'all' : 'changed'} options={{ changed: 'Changed checks', all: 'All checks' }} onChange={(value) => { setAddress({ first, second, ...value === 'all' && { show: 'all' } }, { replace: true }); }} /></div>
      {shown.length ? byArea(shown, (check) => (check.later ?? check.earlier)?.category ?? '').map(([area, items]) => <section key={area} className="mt-5 first-of-type:mt-0"><h2 className="mb-2 text-sm font-semibold text-subtle">{area}</h2><ul className="space-y-3">{items.map((check) => <ComparedCheck key={check.checkId} check={check} />)}</ul></section>)
        : <EmptyState title="Every check has the same status and findings">Choose &ldquo;All checks&rdquo; to see them.</EmptyState>}</Card></>;
}
function Name({ instanceId }: { instanceId: string }): ReactNode { return useHoneypotName()(instanceId); }
const isChanged = ({ change, findingsChanged }: CheckComparison): boolean => change !== 'unchanged' || findingsChanged;
const CHANGES: Readonly<Record<CheckComparison['change'], string>> = { unchanged: 'No change', improved: 'Improved', worsened: 'Worsened', 'now assessed': 'Now assessed', 'no longer assessed': 'No longer assessed', 'only in earlier': 'Only in the earlier assessment', 'only in later': 'Only in the later assessment' };
function ComparedCheck({ check }: { check: CheckComparison }): ReactNode {
  const changed = isChanged(check), label = check.change === 'unchanged' && check.findingsChanged ? 'Same status, different findings' : CHANGES[check.change] ?? check.change;
  return <li data-changed={changed} className={cn('rounded-md border p-4 text-sm', changed && 'border-info/70')}><div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1"><h3 className="font-medium">{check.title}</h3><span className={changed ? 'font-semibold text-info' : 'text-muted-foreground'}>{label}</span></div>
    <div className="grid grid-cols-2 gap-4"><Side label="Earlier" check={check.earlier} /><Side label="Later" check={check.later} /></div></li>;
}
function Side({ label, check }: { label: string; check: Check | null }): ReactNode {
  return <div className="min-w-0"><p className="mb-1.5 text-xs text-muted-foreground">{label}</p>{check ? <><StatusBadge {...checkStatus(check.status)} />{check.findings.length > 0 && <ul className="mt-2 list-disc space-y-1 pl-4 text-subtle">{check.findings.map((finding) => <li key={finding} className="[overflow-wrap:anywhere]">{visibleText(finding)}</li>)}</ul>}
    {check.recommendation && <p className="mt-2 text-subtle [overflow-wrap:anywhere]"><span className="font-medium text-foreground">Recommendation: </span>{visibleText(check.recommendation)}</p>}</> : <span className="text-muted-foreground">Not in this assessment</span>}</div>;
}
