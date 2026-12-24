import { useQueryClient } from '@tanstack/react-query';
import { Check, Clock, LoaderCircle, Minus, TriangleAlert } from 'lucide-react';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { api, errorMessage } from '@/api/client';
import { refreshAssurance, requestKey, useLatestRequest } from '@/api/queries';
import type { AssessmentRequest, Report } from '@/api/types';
import { cn } from '@/lib/utils';
import { ErrorState } from './states';
import { checkStatus, StatusBadge } from './status';
import { Time } from './time';
import { Button } from './ui/button';

export const RUNNER_COMMAND = 'python infrastructure/assurance/assess.py --watch';
const POLL_MS = 5000,
  POLL_LIMIT_MS = 15 * 60_000;
const waiting = (state: string | undefined): boolean => state === 'pending' || state === 'running';

/**
 * Requests an assessment and follows it. This page cannot run one: that needs the runner on the Docker host.
 * It asks for news only while it is open and visible, and stops after a limit. Those questions do not extend the session.
 */
export function RequestAssessment({
  instanceId,
  name,
  latest,
}: {
  instanceId: string;
  name: string;
  latest: Report | null | undefined;
}): ReactNode {
  const queries = useQueryClient(),
    [stopped, setStopped] = useState(false),
    [round, setRound] = useState(0),
    [busy, setBusy] = useState(false),
    [error, setError] = useState<string | null>(null);
  const query = useLatestRequest(instanceId, (state) => (waiting(state) && !stopped ? POLL_MS : false)),
    request = query.data?.request ?? null,
    active = waiting(request?.state),
    requestId = request?.requestId;
  useEffect(() => {
    if (!active) return;
    setStopped(false);
    const timer = setTimeout(() => {
      setStopped(true);
    }, POLL_LIMIT_MS);
    return () => {
      clearTimeout(timer);
    };
  }, [active, requestId, round]);
  const followed = useRef(false);
  useEffect(() => {
    if (followed.current && !active) void refreshAssurance(queries, instanceId);
    followed.current = active;
  }, [active, instanceId, queries]);

  const start = async (): Promise<void> => {
    if (busy || active) return;
    setBusy(true);
    setError(null);
    try {
      queries.setQueryData(requestKey(instanceId), { request: await api.requestAssessment(instanceId) });
    } catch (failure) {
      setError(`The assessment was not requested. ${errorMessage(failure)}`);
    } finally {
      setBusy(false);
    }
  };
  // An older request says nothing about the report shown, which is undefined until it is loaded.
  const relevant =
    request &&
    (active || latest !== undefined) &&
    (active ||
      !latest?.completedAt ||
      request.assessmentId === latest.assessmentId ||
      request.requestedAt > latest.completedAt);
  return (
    <div className="grid gap-3">
      <Button
        aria-disabled={busy || active}
        aria-label={`Request assessment of ${name}`}
        onClick={() => {
          void start();
        }}
        className="justify-self-start"
      >
        Request assessment
      </Button>
      {error && (
        <p role="alert" className="text-sm text-failed">
          {error}
        </p>
      )}
      <div role="status">
        {query.isError ? (
          <ErrorState
            error={query.error}
            onRetry={() => {
              void query.refetch();
            }}
          />
        ) : (
          relevant && <RequestState request={request} earlier={Boolean(latest)} />
        )}
      </div>
      {active && stopped && !query.isError && (
        <div className="flex flex-wrap items-center gap-3 text-sm text-text-muted">
          <p>This page stopped checking after 15 minutes, so the state above may be out of date.</p>
          <Button
            variant="outline"
            onClick={() => {
              setRound(round + 1);
              void query.refetch();
            }}
          >
            Check again
          </Button>
        </div>
      )}
    </div>
  );
}

const STATES = {
  pending: { icon: Clock, colour: 'text-text', title: 'Waiting for the assessment runner on this computer' },
  running: { icon: LoaderCircle, colour: 'text-text', title: 'Assessment is running' },
  completed: { icon: Check, colour: 'text-passed', title: 'Assessment finished' },
  interrupted: { icon: TriangleAlert, colour: 'text-warning', title: 'Assessment was interrupted' },
  expired: { icon: Minus, colour: 'text-unknown', title: 'Request expired' },
} as const;
/** It never shows progress, because this page cannot know it. */
function RequestState({ request, earlier }: { request: AssessmentRequest; earlier: boolean }): ReactNode {
  const {
      icon: Icon,
      colour,
      title,
    } = STATES[request.state] ?? { icon: Minus, colour: 'text-unknown', title: 'State unknown' },
    dashed = request.state === 'pending' || request.state === 'expired',
    old = earlier && ' The results here are from an earlier assessment.';
  return (
    <div
      data-state={request.state}
      className={cn('grid gap-3.5 rounded-[10px] border border-[#6f8f98] p-4', dashed && 'border-dashed')}
    >
      <div className="flex items-start gap-3.5">
        <Icon aria-hidden strokeWidth={1.8} className={cn('mt-0.5 size-5.5 shrink-0', colour)} />
        <div className="min-w-0 flex-1">
          <p className="font-semibold">{title}</p>
          <p className="mt-0.5 text-text-muted">
            {request.state === 'pending' ? (
              <>
                Nothing is running yet. If the runner is not active, start it with this command in the project folder.
                {old}
              </>
            ) : request.state === 'running' ? (
              <>
                The runner started it <Time value={request.startedAt} />. It usually takes less than a minute. You can
                leave this page.{old}
              </>
            ) : request.state === 'completed' ? (
              <>
                Requested <Time value={request.requestedAt} />, completed <Time value={request.completedAt} />.
              </>
            ) : request.state === 'interrupted' ? (
              <>
                It started <Time value={request.startedAt} /> but did not finish, so it has no overall result, and
                nothing was saved as passed. Request it again.{old}{' '}
                {request.assessmentId && (
                  <Link
                    to={`/assurance/reports/${encodeURIComponent(request.assessmentId)}`}
                    className="link text-text"
                  >
                    View what was recorded
                  </Link>
                )}
              </>
            ) : request.state === 'expired' ? (
              <>
                No runner took it within 24 hours, so nothing was assessed. Start the runner, then request it again.
                {old}
              </>
            ) : null}
          </p>
          {request.state === 'completed' && request.overallResult && (
            <p className="mt-2.5">
              <StatusBadge {...checkStatus(request.overallResult)} />
            </p>
          )}
        </div>
      </div>
      {request.state === 'pending' && (
        <>
          <RunnerCommand />
          <p className="text-sm text-text-muted">
            An active runner looks for requests every few seconds. Requested <Time value={request.requestedAt} />. The
            request expires <Time value={request.expiresAt} />.
          </p>
        </>
      )}
    </div>
  );
}
export function RunnerCommand(): ReactNode {
  const [state, setState] = useState<'copied' | 'failed' | null>(null);
  const copy = async (): Promise<void> => {
    try {
      await navigator.clipboard.writeText(RUNNER_COMMAND);
      setState('copied');
    } catch {
      setState('failed');
    }
  };
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-3.5 gap-y-2 rounded-control bg-[#0c1b20] px-3.5 py-3">
      <code
        tabIndex={0}
        aria-label="Command that starts the runner"
        className="min-w-0 font-mono text-[13.5px] [overflow-wrap:anywhere]"
      >
        {RUNNER_COMMAND}
      </code>
      <Button
        variant="outline"
        onClick={() => {
          void copy();
        }}
      >
        {state === 'copied' ? 'Copied' : 'Copy command'}
      </Button>
      {state === 'failed' && (
        <p role="alert" className="w-full text-sm text-failed">
          The browser did not allow copying. Select the command and copy it.
        </p>
      )}
    </div>
  );
}
