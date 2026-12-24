import { useEffect, type ReactNode } from 'react';
import { Link, useParams, useSearchParams } from 'react-router';
import { ApiError } from '@/api/client';
import { useAssessments, useComparison, useHoneypotName, useHoneypots, useReport } from '@/api/queries';
import type { Check, CheckComparison, Honeypot, PastAssessment } from '@/api/types';
import { visibleText } from '@/components/captured';
import { CheckStrip } from '@/components/check-comb';
import { Pagination, useCursor } from '@/components/data-table';
import { BackLink, Facts, PageHeader } from '@/components/page';
import { byArea, counts, ReportView } from '@/components/report';
import { EmptyState, LoadingState, QueryView } from '@/components/states';
import { checkStatus, StatusText, verdict } from '@/components/status';
import { Time, useZone } from '@/components/time';
import { Card, CardTitle, DisplayTitle } from '@/components/ui/card';
import { Field, Select } from '@/components/ui/field';
import { areaOf, arrangeResults } from '@/lib/checks';
import { formatTime } from '@/lib/time';
import { cn } from '@/lib/utils';
import { AssuranceTabs, comparePath, ComparePrevious, historyPath, reportPath } from './assurance';

const missing = (error: unknown): boolean => error instanceof ApiError && [400, 404].includes(error.status);

/** Every honeypot, or one of them. */
export function HistoryPage(): ReactNode {
  const { instanceId } = useParams(),
    query = useHoneypots(),
    shown = query.data?.items.filter((honeypot) => !instanceId || honeypot.instanceId === instanceId);
  if (instanceId && shown?.length === 0)
    return (
      <>
        <PageHeader key="missing" title="Honeypot not found" subtitle="No honeypot has this address." />
        <BackLink to="/assurance/history">All histories</BackLink>
      </>
    );
  return (
    <>
      <PageHeader
        title="Assessment history"
        subtitle={
          instanceId ? (
            <>
              Newest first.{' '}
              <Link to="/assurance/history" className="link text-text">
                Show every honeypot
              </Link>
            </>
          ) : (
            'Every assessment of each honeypot, newest first.'
          )
        }
      />
      <AssuranceTabs />
      <QueryView query={query} loading="h-80">
        {() =>
          shown!.length ? (
            shown!.map((honeypot) => (
              <History key={honeypot.instanceId} honeypot={honeypot} limit={instanceId ? 20 : 5} />
            ))
          ) : (
            <Card>
              <EmptyState title="No honeypots registered" />
            </Card>
          )
        }
      </QueryView>
    </>
  );
}
function History({ honeypot: { instanceId, name }, limit }: { honeypot: Honeypot; limit: number }): ReactNode {
  const pages = useCursor(instanceId),
    query = useAssessments(instanceId, { limit, before: pages.cursor });
  return (
    <Card aria-busy={query.isPlaceholderData} className="overflow-hidden p-0">
      <DisplayTitle className="p-5 pb-3.5">
        <Link to={historyPath(instanceId)} className="rounded hover:underline">
          {name}
        </Link>
      </DisplayTitle>
      <QueryView query={query} loading="m-5 h-48 w-auto">
        {({ items, nextBefore }) =>
          items.length || pages.page > 1 ? (
            <>
              <ul aria-label={`Assessments of ${name}`}>
                {items.map((assessment, index) => (
                  <PastRow
                    key={assessment.assessmentId}
                    assessment={assessment}
                    before={
                      assessment.state === 'completed'
                        ? items.slice(index + 1).find(({ state }) => state === 'completed')
                        : undefined
                    }
                  />
                ))}
              </ul>
              <Pagination pages={pages} nextCursor={nextBefore} busy={query.isPlaceholderData} />
            </>
          ) : (
            <p className="px-5 pb-[22px] text-text-muted">
              Not assessed yet. Assessments are listed here once they have started.
            </p>
          )
        }
      </QueryView>
    </Card>
  );
}
function PastRow({
  assessment,
  before,
}: {
  assessment: PastAssessment;
  before: PastAssessment | undefined;
}): ReactNode {
  const { zone } = useZone(),
    { assessmentId, startedAt, results, state } = assessment,
    done = state === 'completed';
  return (
    <li className="row flex-wrap gap-x-[22px] gap-y-2">
      <Link to={reportPath(assessmentId)} className="row-link flex-[0_0_140px]">
        <Time value={startedAt} short />
      </Link>
      <StatusText {...verdict(assessment)} className="flex-[1_1_130px] font-semibold" />
      {done && <CheckStrip statuses={arrangeResults(results)} />}
      <span className="flex-[0_1_200px] text-text-muted">{counts(assessment.counts)}</span>
      <span className="relative z-[1] flex-[0_0_160px]">
        {before && (
          <Link
            to={comparePath(before.assessmentId, assessmentId)}
            aria-label={`Compare with previous, assessment started ${formatTime(startedAt, zone)}`}
            className="link"
          >
            Compare with previous
          </Link>
        )}
      </span>
    </li>
  );
}

export function ReportPage(): ReactNode {
  const { assessmentId = '' } = useParams(),
    query = useReport(assessmentId);
  const back = <BackLink to="/assurance">Assurance</BackLink>;
  if (missing(query.error))
    return (
      <>
        {back}
        <PageHeader key="missing" title="Report not found" subtitle="No assessment has this address." />
      </>
    );
  if (!query.data || query.isError)
    return (
      <>
        {back}
        <PageHeader key="waiting" title="Assessment report" />
        <Card>
          {query.isError ? <QueryView query={query}>{() => null}</QueryView> : <LoadingState className="h-96" />}
        </Card>
      </>
    );
  const report = query.data,
    { instance } = report;
  return (
    <>
      <BackLink to={historyPath(instance.instanceId)}>History of {instance.name}</BackLink>
      <PageHeader key="loaded" title="Assessment report" subtitle={instance.name} />
      <Card>
        <div className="mb-2 flex flex-wrap items-baseline justify-between gap-3">
          <CardTitle>Assessment</CardTitle>
          {report.state === 'completed' && <ComparePrevious assessment={report} name={instance.name} />}
        </div>
        <Facts
          items={[
            ['Honeypot', `${instance.name} (${instance.instanceId}, ${instance.honeypotType})`],
            ['Started', <Time value={report.startedAt} both />],
            ['Completed', report.completedAt ? <Time value={report.completedAt} both /> : `No, ${report.state}`],
            ['Assessment ID', report.assessmentId],
          ]}
        />
      </Card>
      <Card>
        <CardTitle className="mb-4">Results</CardTitle>
        <ReportView report={report} />
      </Card>
    </>
  );
}

/** Any two completed assessments of one honeypot. Without a choice in the address these are the latest two. */
export function ComparisonPage(): ReactNode {
  const [address, setAddress] = useSearchParams(),
    honeypots = useHoneypots(),
    first = address.get('first') ?? '',
    second = address.get('second') ?? '',
    chosen = first !== '' && second !== '',
    query = useComparison(first, second, chosen),
    compared = chosen ? query.data : undefined;
  const instanceId =
      compared?.instanceId ?? address.get('honeypot') ?? (chosen ? '' : (honeypots.data?.items[0]?.instanceId ?? '')),
    past = useAssessments(instanceId, { limit: 100 }),
    completed = past.isPlaceholderData ? undefined : past.data?.items.filter(({ state }) => state === 'completed'),
    latest = completed?.[0]?.assessmentId,
    previous = completed?.[1]?.assessmentId;
  useEffect(() => {
    if (!chosen && latest && previous) setAddress({ first: previous, second: latest }, { replace: true });
  }, [chosen, latest, previous, setAddress]);
  const choose = (earlier: string, later: string): void => {
      setAddress({ first: earlier, second: later });
    },
    earlier = compared?.earlier.assessmentId ?? first,
    later = compared?.later.assessmentId ?? second;
  return (
    <>
      <PageHeader
        title="Compare assessments"
        subtitle="What changed between two completed assessments of one honeypot."
      />
      <AssuranceTabs />
      <Card className="overflow-hidden p-0">
        <div className="grid gap-4 p-5">
          <div role="group" aria-label="Assessments to compare" className="flex flex-wrap items-end gap-3">
            <Field label="Honeypot" className="flex-[1_1_180px]">
              <Select
                value={instanceId}
                onChange={(event) => {
                  setAddress({ honeypot: event.target.value });
                }}
              >
                {!instanceId && <option value="">Choose a honeypot</option>}
                {honeypots.data?.items.map((honeypot) => (
                  <option key={honeypot.instanceId} value={honeypot.instanceId}>
                    {honeypot.name}
                  </option>
                ))}
              </Select>
            </Field>
            <Choose
              label="Earlier"
              value={earlier}
              options={completed}
              other={later}
              onChange={(id) => {
                choose(id, later);
              }}
            />
            <Choose
              label="Later"
              value={later}
              options={completed}
              other={earlier}
              onChange={(id) => {
                choose(earlier, id);
              }}
            />
          </div>
          {compared && !query.isError && <Changes checks={compared.checks} instanceId={compared.instanceId} />}
        </div>
        {chosen ? (
          missing(query.error) ? (
            <div className="p-5 pt-0">
              <EmptyState title="Comparison not available">
                Choose two completed assessments of the same honeypot.
              </EmptyState>
            </div>
          ) : (
            <QueryView query={query} loading="m-5 h-80 w-auto">
              {({ checks, ...sides }) => (
                <Compared checks={checks} earlier={sides.earlier.assessmentId} later={sides.later.assessmentId} />
              )}
            </QueryView>
          )
        ) : (
          <div className="p-5 pt-0">
            <QueryView query={past} loading="h-40">
              {() =>
                completed && completed.length < 2 ? (
                  <EmptyState title="Nothing to compare yet">
                    This honeypot needs two completed assessments. It has {completed.length}.
                  </EmptyState>
                ) : (
                  <LoadingState className="h-40" />
                )
              }
            </QueryView>
          </div>
        )}
      </Card>
    </>
  );
}
function Choose({
  label,
  value,
  options = [],
  other,
  onChange,
}: {
  label: string;
  value: string;
  options?: PastAssessment[];
  other: string;
  onChange: (id: string) => void;
}): ReactNode {
  const { zone } = useZone();
  return (
    <Field label={label} className="flex-[1_1_220px]">
      <Select
        value={value}
        disabled={options.length < 2}
        onChange={(event) => {
          onChange(event.target.value);
        }}
      >
        {!options.some(({ assessmentId }) => assessmentId === value) && (
          <option value={value}>{value ? 'An older assessment' : 'Not available'}</option>
        )}
        {options.map((assessment) => (
          <option
            key={assessment.assessmentId}
            value={assessment.assessmentId}
            disabled={assessment.assessmentId === other}
          >
            {formatTime(assessment.startedAt, zone)}, {verdict(assessment).label.toLowerCase()}
          </option>
        ))}
      </Select>
    </Field>
  );
}
const isChanged = ({ change, findingsChanged }: CheckComparison): boolean => change !== 'unchanged' || findingsChanged;
function Changes({ checks, instanceId }: { checks: CheckComparison[]; instanceId: string }): ReactNode {
  const name = useHoneypotName()(instanceId),
    changed = checks.filter(isChanged).length;
  return (
    <div role="status">
      <DisplayTitle>
        {changed ? `${changed} of ${checks.length} checks changed` : 'No check changed'} on {name}
      </DisplayTitle>
    </div>
  );
}
const inOrder = (checks: CheckComparison[]): CheckComparison[] =>
  byArea(checks, (check) => areaOf((check.later ?? check.earlier)!)).flatMap(([, items]) => items);
const line = 'grid grid-cols-2 items-start gap-3 px-5 nav:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_minmax(0,1fr)]';
/** Changed checks first, then all others. */
function Compared({
  checks,
  earlier,
  later,
}: {
  checks: CheckComparison[];
  earlier: string;
  later: string;
}): ReactNode {
  return (
    <>
      <div className={cn(line, 'border-t bg-panel-sunken py-3 text-sm text-text-muted')}>
        <span className="max-nav:col-span-2">Check</span>
        <span>
          Earlier,{' '}
          <Link to={reportPath(earlier)} aria-label="Full report of the earlier assessment" className="link">
            full report
          </Link>
        </span>
        <span>
          Later,{' '}
          <Link to={reportPath(later)} aria-label="Full report of the later assessment" className="link">
            full report
          </Link>
        </span>
      </div>
      <ul>
        {[...inOrder(checks.filter(isChanged)), ...inOrder(checks.filter((check) => !isChanged(check)))].map(
          (check) => (
            <ComparedCheck key={check.checkId} check={check} />
          ),
        )}
      </ul>
    </>
  );
}
const CHANGES: Readonly<Record<CheckComparison['change'], string>> = {
  unchanged: 'The status is the same, but the findings differ',
  improved: 'The result improved',
  worsened: 'The result got worse',
  'now assessed': 'It was not assessed before',
  'no longer assessed': 'It could not be assessed this time',
  'only in earlier': 'Only the earlier assessment has it',
  'only in later': 'Only the later assessment has it',
};
function ComparedCheck({ check }: { check: CheckComparison }): ReactNode {
  const changed = isChanged(check),
    one = (check.later ?? check.earlier)!;
  return (
    <li data-changed={changed} className={cn(line, 'border-t py-[11px]', changed && 'bg-selected')}>
      <div className="max-nav:col-span-2">
        <h3 className="font-[550]">{check.title}</h3>
        <p className="text-sm text-text-muted">{areaOf(one)}</p>
        {changed && (
          <p className="mt-1 text-sm">
            <strong className="font-semibold">Changed.</strong> {CHANGES[check.change] ?? check.change}.
          </p>
        )}
      </div>
      <Side check={check.earlier} detailed={changed} />
      <Side check={check.later} detailed={changed} />
    </li>
  );
}
function Side({ check, detailed }: { check: Check | null; detailed: boolean }): ReactNode {
  return (
    <div className="min-w-0">
      {check ? (
        <>
          <StatusText {...checkStatus(check.status)} />
          {detailed && check.findings.length > 0 && (
            <ul className="mt-1.5 list-disc space-y-1 pl-4 text-sm">
              {check.findings.map((finding) => (
                <li key={finding} className="[overflow-wrap:anywhere]">
                  {visibleText(finding)}
                </li>
              ))}
            </ul>
          )}
          {detailed && check.recommendation && (
            <p className="mt-1.5 text-sm [overflow-wrap:anywhere]">
              <span className="text-subtle">What to do: </span>
              {visibleText(check.recommendation)}
            </p>
          )}
        </>
      ) : (
        <span className="text-text-muted">Not in this assessment</span>
      )}
    </div>
  );
}
