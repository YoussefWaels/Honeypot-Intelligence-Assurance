import type { ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router';
import { useAssessments, useHoneypots, useLatestReport } from '@/api/queries';
import type { AssessmentSummary, Honeypot } from '@/api/types';
import { RequestAssessment } from '@/components/assessment-request';
import { FilterBar, HoneypotFilter } from '@/components/filters';
import { PageHeader } from '@/components/page';
import { ReportView } from '@/components/report';
import { EmptyState, QueryView } from '@/components/states';
import { Card, CardTitle } from '@/components/ui/card';

const link = 'rounded text-sm font-medium text-accent-foreground hover:underline';
export const reportPath = (assessmentId: string): string => `/assurance/reports/${encodeURIComponent(assessmentId)}`;
export const comparePath = (first: string, second: string): string => `/assurance/compare?${new URLSearchParams({ first, second })}`;
export const historyPath = (instanceId: string): string => `/assurance/history/${encodeURIComponent(instanceId)}`;

export function AssurancePage(): ReactNode {
  const [address, setAddress] = useSearchParams(), instanceId = address.get('honeypot') ?? '';
  return <><PageHeader title="Assurance" subtitle="The latest completed assessment of each honeypot"><FilterBar><HoneypotFilter value={instanceId} onChange={(value) => { setAddress(value ? { honeypot: value } : {}); }} /></FilterBar></PageHeader>
    <QueryView query={useHoneypots()}>{({ items }) => {
      const shown = items.filter((honeypot) => !instanceId || honeypot.instanceId === instanceId);
      return shown.length ? shown.map((honeypot) => <Latest key={honeypot.instanceId} honeypot={honeypot} />) : <Card><EmptyState title={items.length ? 'No honeypot matches' : 'No honeypots registered'}>{items.length > 0 && 'Choose another honeypot.'}</EmptyState></Card>;
    }}</QueryView></>;
}
function Latest({ honeypot: { instanceId, name } }: { honeypot: Honeypot }): ReactNode {
  const query = useLatestReport(instanceId), report = query.data?.report ?? null;
  return <Card><div className="mb-4 flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2"><CardTitle><Link to={`/honeypots/${encodeURIComponent(instanceId)}`} className="rounded hover:underline">{name}</Link></CardTitle>
      <p className="flex flex-wrap gap-x-5 gap-y-1">{report && <><Link to={reportPath(report.assessmentId)} aria-label={`Full report of ${name}`} className={link}>Full report</Link><ComparePrevious assessment={report} name={name} /></>}<Link to={historyPath(instanceId)} aria-label={`History of ${name}`} className={link}>History</Link></p></div>
    <div className="space-y-5"><RequestAssessment instanceId={instanceId} name={name} latest={query.data?.report} />
      <QueryView query={query}>{() => report ? <ReportView report={report} compact /> : <EmptyState title="No completed assessment">The state of this honeypot is unknown until an assessment is completed.</EmptyState>}</QueryView></div></Card>;
}
/** Shown only if there is an earlier completed assessment. Looked up in the background, because a finished assessment triggers it. */
export function ComparePrevious({ assessment, name }: { assessment: AssessmentSummary & { instanceId: string }; name: string }): ReactNode {
  const { data, isPlaceholderData } = useAssessments(assessment.instanceId, { limit: 20, before: assessment.assessmentId }, true), previous = data?.items.find(({ state }) => state === 'completed');
  return previous && !isPlaceholderData && <Link to={comparePath(previous.assessmentId, assessment.assessmentId)} aria-label={`Compare with previous assessment of ${name}`} className={link}>Compare with previous</Link>;
}
