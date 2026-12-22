import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { api, errorMessage } from '@/api/client';
import { refreshAssurance, requestKey, useLatestRequest } from '@/api/queries';
import type { AssessmentRequest, Report } from '@/api/types';
import { ErrorState } from './states';
import { checkStatus, StatusBadge } from './status';
import { Time } from './time';
import { Button } from './ui/button';

export const RUNNER_COMMAND = 'python infrastructure/assurance/assess.py --watch';
const POLL_MS = 5000, POLL_LIMIT_MS = 15 * 60_000;
const link = 'rounded font-medium text-accent-foreground hover:underline';
const waiting = (state: string | undefined): boolean => state === 'pending' || state === 'running';

/**
 * Requests an assessment and follows it. This page cannot run one: that needs the runner on the Docker host.
 * It asks for news only while it is open and visible, and stops after a limit. Those questions do not extend the session.
 */
export function RequestAssessment({ instanceId, name, latest }: { instanceId: string; name: string; latest: Report | null | undefined }): ReactNode {
  const queries = useQueryClient(), [stopped, setStopped] = useState(false), [round, setRound] = useState(0), [busy, setBusy] = useState(false), [error, setError] = useState<string | null>(null);
  const query = useLatestRequest(instanceId, (state) => waiting(state) && !stopped ? POLL_MS : false), request = query.data?.request ?? null, active = waiting(request?.state), requestId = request?.requestId;
  useEffect(() => {
    if (!active) return;
    setStopped(false);
    const timer = setTimeout(() => { setStopped(true); }, POLL_LIMIT_MS);
    return () => { clearTimeout(timer); };
  }, [active, requestId, round]);
  const followed = useRef(false);
  useEffect(() => {
    if (followed.current && !active) void refreshAssurance(queries, instanceId);
    followed.current = active;
  }, [active, instanceId, queries]);

  const start = async (): Promise<void> => {
    if (busy || active) return;
    setBusy(true); setError(null);
    try { queries.setQueryData(requestKey(instanceId), { request: await api.requestAssessment(instanceId) }); } catch (failure) { setError(`The assessment was not requested. ${errorMessage(failure)}`); } finally { setBusy(false); }
  };
  // An older request says nothing about the report shown, which is undefined until it is loaded.
  const relevant = request && (active || latest !== undefined) && (active || !latest?.completedAt || request.assessmentId === latest.assessmentId || request.requestedAt > latest.completedAt);
  return <div className="space-y-3"><Button aria-disabled={busy || active} aria-label={`Start assessment of ${name}`} onClick={() => { void start(); }} className="aria-disabled:cursor-not-allowed aria-disabled:opacity-50">Start assessment</Button>
    {error && <p role="alert" className="text-sm text-danger">{error}</p>}
    <div role="status">{query.isError ? <ErrorState error={query.error} onRetry={() => { void query.refetch(); }} /> : relevant && <RequestState request={request} />}</div>
    {active && stopped && !query.isError && <div className="flex flex-wrap items-center gap-3 text-sm text-subtle"><p>This page stopped checking after 15 minutes, so the state above may be out of date.</p><Button variant="outline" size="sm" onClick={() => { setRound(round + 1); void query.refetch(); }}>Check again</Button></div>}</div>;
}

const box = 'space-y-2 rounded-md border border-input px-4 py-3 text-sm text-subtle';
function RequestState({ request }: { request: AssessmentRequest }): ReactNode {
  const title = (text: string): ReactNode => <p className="font-semibold text-foreground">{text}</p>;
  switch (request.state) {
    case 'pending': return <div className={box}>{title('Waiting for the assessment runner')}<p>The assessment has not started. It starts only when the assessment runner is active on this computer. If it is not, open a terminal in the project folder and run:</p>
      <pre tabIndex={0} aria-label="Command that starts the assessment runner" className="overflow-x-auto rounded-md border bg-background px-3 py-2 font-mono text-xs text-foreground">{RUNNER_COMMAND}</pre>
      <p>An active runner looks for requests every 15 seconds. Requested <Time value={request.requestedAt} />. The request expires <Time value={request.expiresAt} />.</p></div>;
    case 'running': return <div className={box}>{title('Assessment running')}<p>The runner started it <Time value={request.startedAt} />. It usually takes less than a minute. Any result below is from an earlier assessment.</p></div>;
    case 'completed': return <div className={box}>{title('Requested assessment completed')}<p className="flex flex-wrap items-center gap-x-3 gap-y-1">{request.overallResult && <StatusBadge {...checkStatus(request.overallResult)} />}<span>Requested <Time value={request.requestedAt} />, completed <Time value={request.completedAt} />.</span></p></div>;
    case 'interrupted': return <div className={box}>{title('Assessment interrupted')}<p>It started <Time value={request.startedAt} /> but did not finish, so it has no overall result. It is not repeated automatically: start a new assessment.{' '}{request.assessmentId && <Link to={`/assurance/reports/${encodeURIComponent(request.assessmentId)}`} className={link}>View what was recorded</Link>}</p></div>;
    case 'expired': return <div className={box}>{title('Request expired')}<p>No runner took this request within 24 hours, so nothing was assessed. It expired <Time value={request.expiresAt} />. Make sure the runner is active, then start a new assessment.</p></div>;
    default: return <div className={box}>{title('State unknown')}</div>;
  }
}
