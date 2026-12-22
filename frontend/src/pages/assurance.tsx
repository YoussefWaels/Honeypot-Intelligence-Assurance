import { useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { useAssessments, useHoneypots } from '@/api/queries';
import type { AssessmentSummary } from '@/api/types';
import { DataTable, Pagination, useCursor, type Column } from '@/components/data-table';
import { FilterBar, HoneypotFilter } from '@/components/filters';
import { PageHeader } from '@/components/page';
import { EmptyState, QueryView } from '@/components/states';
import { assessmentStatus, StatusBadge } from '@/components/status';
import { Time } from '@/components/time';
import { Card } from '@/components/ui/card';
import { counts } from './honeypots';

const columns: Column<AssessmentSummary>[] = [
  { header: 'Started', cell: ({ startedAt }) => <Time value={startedAt} /> },
  { header: 'Result', cell: (assessment) => <StatusBadge {...assessmentStatus(assessment)} /> },
  { header: 'Checks', cell: (assessment) => counts(assessment.counts), className: 'w-full min-w-44' },
  { header: 'Completed', cell: ({ completedAt }) => completedAt ? <Time value={completedAt} /> : 'Not completed' },
];
export function AssurancePage(): ReactNode {
  const honeypots = useHoneypots(), [chosen, setChosen] = useState(''), instanceId = chosen || (honeypots.data?.items[0]?.instanceId ?? '');
  const pages = useCursor(instanceId), query = useAssessments(instanceId, { limit: 20, before: pages.cursor });
  return <><PageHeader title="Assurance" subtitle="Assessments of each honeypot, newest first"><FilterBar><HoneypotFilter all={false} value={instanceId} onChange={setChosen} /></FilterBar></PageHeader>
    <Card aria-busy={query.isPlaceholderData}><QueryView query={honeypots}>{({ items }) => !items.length ? <EmptyState title="No honeypots registered" /> : <QueryView query={query}>{({ items: assessments, nextBefore }) => assessments.length
      ? <><DataTable label="Assessments" columns={columns} rows={assessments} rowKey={(assessment) => assessment.assessmentId} /><Pagination pages={pages} nextCursor={nextBefore} busy={query.isPlaceholderData} />
        <p className="mt-4 text-sm"><Link to={`/honeypots/${encodeURIComponent(instanceId)}`} className="rounded text-accent-foreground hover:underline">View the latest report</Link></p></>
      : <EmptyState title="No assessments yet">This honeypot has not been assessed.</EmptyState>}</QueryView>}</QueryView></Card></>;
}
