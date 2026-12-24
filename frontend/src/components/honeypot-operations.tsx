import { useQueryClient } from '@tanstack/react-query';
import { Check, Clock, LoaderCircle, Minus, TriangleAlert } from 'lucide-react';
import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { api, ApiError, errorMessage } from '@/api/client';
import {
  OPERATIONS_KEY,
  refreshHoneypots,
  unfinished,
  useHoneypotOperations,
  useHoneypotTemplates,
} from '@/api/queries';
import type { Honeypot, HoneypotAction, HoneypotOperation, RemovedHoneypot } from '@/api/types';
import { cn } from '@/lib/utils';
import { RunnerCommand } from './assessment-request';
import { ErrorState, QueryView } from './states';
import { Button } from './ui/button';
import { Card, DisplayTitle } from './ui/card';
import { Field, Input } from './ui/field';

const DAY = 24 * 3_600_000;
export interface Operations {
  items: HoneypotOperation[];
  /** Those that ended while this page was open. */ followed: ReadonlySet<string>;
  error: ReactNode;
}
/**
 * Follows what was requested. This page cannot carry it out: that needs the runner on the Docker host.
 * It asks for news only while something is unfinished and the page is visible. Those questions do not extend the session.
 */
export function useOperations(): Operations {
  const queries = useQueryClient(),
    query = useHoneypotOperations(),
    [followed, setFollowed] = useState<ReadonlySet<string>>(new Set()),
    before = useRef<HoneypotOperation[]>([]),
    items = query.data?.items;
  useEffect(() => {
    if (!items) return;
    const waiting = items.filter(unfinished),
      ended = before.current.filter(({ operationId }) => !waiting.some((one) => one.operationId === operationId));
    before.current = waiting;
    if (!ended.length) return;
    setFollowed((old) => new Set([...old, ...ended.map(({ operationId }) => operationId)]));
    void refreshHoneypots(
      queries,
      ended.map(({ instanceId }) => instanceId),
    );
  }, [items, queries]);
  return {
    items: items ?? [],
    followed,
    error: query.isError && (
      <ErrorState
        error={query.error}
        onRetry={() => {
          void query.refetch();
        }}
      />
    ),
  };
}
/** Shown at once, and then followed. */
function useRequest(): {
  busy: boolean;
  error: string | null;
  send: (request: () => Promise<HoneypotOperation>) => Promise<boolean>;
} {
  const queries = useQueryClient(),
    [busy, setBusy] = useState(false),
    [error, setError] = useState<string | null>(null);
  return {
    busy,
    error,
    send: async (request) => {
      setBusy(true);
      setError(null);
      try {
        const operation = await request();
        queries.setQueryData<{ items: HoneypotOperation[] }>(OPERATIONS_KEY, (old) => ({
          items: [operation, ...(old?.items ?? []).filter(({ operationId }) => operationId !== operation.operationId)],
        }));
        return true;
      } catch (failure) {
        setError(
          failure instanceof ApiError && failure.code === 'unreachable'
            ? 'The server did not answer, so it is not known whether the request was saved. Refresh before trying again.'
            : `Not requested. ${errorMessage(failure)}`,
        );
        void queries.invalidateQueries({ queryKey: OPERATIONS_KEY });
        return false;
      } finally {
        setBusy(false);
      }
    },
  };
}

const DOING = { create: 'Creating', start: 'Starting', stop: 'Stopping', restart: 'Restarting', remove: 'Removing' },
  DONE = { create: 'created', start: 'started', stop: 'stopped', restart: 'restarted', remove: 'removed' };
const REASONS: Readonly<Record<string, string>> = {
  start_failed: 'Docker could not start it.',
  not_ready: 'It did not answer in time.',
  stop_failed: 'It is still running.',
  events_waiting: 'Not all of its events were stored yet, so nothing was removed. Try again in a minute.',
  interrupted: 'The runner did not finish. Check that Docker and the runner are active, then try again.',
};
const RESULTS: Readonly<Record<HoneypotOperation['action'], string>> = {
  create: 'It is running and recording.',
  start: 'It is running and recording again.',
  restart: 'It is running and recording again.',
  stop: 'It records nothing until it is started again. Its events stay.',
  remove: 'It is no longer listed here. Its events, alerts and assessments stay.',
};
function OperationState({ operation: { action, state, reason } }: { operation: HoneypotOperation }): ReactNode {
  const [Icon, colour, title] = (
    {
      pending: [Clock, 'text-text', 'Waiting for the runner on this computer'],
      running: [LoaderCircle, 'text-text', DOING[action]],
      succeeded: [Check, 'text-passed', DONE[action].replace(/^./, (letter) => letter.toUpperCase())],
      failed: [TriangleAlert, 'text-failed', `Could not be ${DONE[action]}`],
      expired: [Minus, 'text-unknown', 'Request dropped'],
    } as const
  )[state] ?? [Minus, 'text-unknown', 'State unknown'];
  return (
    <div
      data-state={state}
      className={cn(
        'grid gap-3.5 rounded-[10px] border border-[#6f8f98] p-4',
        (state === 'pending' || state === 'expired') && 'border-dashed',
      )}
    >
      <div className="flex items-start gap-3.5">
        <Icon aria-hidden strokeWidth={1.8} className={cn('mt-0.5 size-5.5 shrink-0', colour)} />
        <div className="min-w-0 flex-1">
          <p className="font-semibold">{title}</p>
          <p className="mt-0.5 text-text-muted">
            {state === 'pending'
              ? 'Nothing has changed yet. If the runner is not active, start it with this command in the project folder.'
              : state === 'running'
                ? 'This usually takes less than a minute. You can leave this page.'
                : state === 'succeeded'
                  ? RESULTS[action]
                  : state === 'expired'
                    ? 'No runner carried it out within 10 minutes, so nothing was changed. Start the runner, then request it again.'
                    : state === 'failed'
                      ? `${REASONS[reason ?? ''] ?? 'The window of the runner shows what went wrong.'}${action === 'create' ? ' Nothing was left behind.' : ''}`
                      : null}
          </p>
        </div>
      </div>
      {state === 'pending' && (
        <>
          <RunnerCommand />
          <p className="text-sm text-text-muted">An active runner looks for requests every few seconds.</p>
        </>
      )}
    </div>
  );
}

/** What was last requested, unless something newer already says how the honeypot is. */
function current(
  { instanceId, statusAsOf, operation }: Honeypot,
  { items, followed }: Operations,
): HoneypotOperation | null {
  const latest =
    items.find((one) => one.instanceId === instanceId && one.action !== 'create') ??
    (operation?.action === 'create' ? null : operation);
  if (!latest || unfinished(latest)) return latest;
  if (latest.state === 'succeeded') return followed.has(latest.operationId) ? latest : null;
  return statusAsOf && Date.parse(statusAsOf) > Date.parse(latest.finishedAt ?? latest.requestedAt) ? null : latest;
}
const LABELS = { start: 'Start', stop: 'Stop', restart: 'Restart', remove: 'Remove' } as const;
export function HoneypotControls({ honeypot, operations }: { honeypot: Honeypot; operations: Operations }): ReactNode {
  const { instanceId, name, status, template } = honeypot,
    { busy, error, send } = useRequest(),
    [asking, setAsking] = useState<'stop' | 'remove' | null>(null),
    heading = useRef<HTMLHeadingElement>(null),
    opened = useRef<HTMLButtonElement | null>(null),
    id = useId();
  const operation = current(honeypot, operations),
    locked = busy || (operation !== null && unfinished(operation));
  useEffect(() => {
    if (asking) heading.current?.focus();
  }, [asking]);
  const actions = (['start', 'stop', 'restart', 'remove'] as const).filter(
    (action) => action === 'remove' || (action === 'start' ? status !== 'available' : status !== 'stopped'),
  );
  const close = (): void => {
    setAsking(null);
    opened.current?.focus();
  };
  const request = async (action: HoneypotAction): Promise<void> => {
    if (!locked) {
      await send(() => api.requestOperation(instanceId, action));
      close();
    }
  };
  if (honeypot.managementMode !== 'managed')
    return <p className="text-sm text-text-muted">It is run outside this project, so it cannot be controlled here.</p>;
  return (
    <div className="grid gap-3.5">
      <div role="group" aria-label={`Control ${name}`} className="flex flex-wrap gap-2.5">
        {actions.map((action) => (
          <Button
            key={action}
            variant={action === 'remove' ? 'ghost' : 'outline'}
            aria-label={`${LABELS[action]} ${name}`}
            aria-disabled={locked}
            aria-expanded={action === 'stop' || action === 'remove' ? asking === action : undefined}
            onClick={(event) => {
              if (locked) return;
              opened.current = event.currentTarget;
              if (action === 'stop' || action === 'remove') setAsking(action);
              else void request(action);
            }}
          >
            {LABELS[action]}
          </Button>
        ))}
      </div>
      {asking && !(operation && unfinished(operation)) && (
        <section aria-labelledby={id} className="rounded-[10px] border border-[#6f8f98] bg-page px-[18px] py-4">
          <h3 id={id} ref={heading} tabIndex={-1} className="font-semibold outline-none [overflow-wrap:anywhere]">
            {LABELS[asking]} {name}?
          </h3>
          <p className="mt-1.5 text-text-muted">
            {asking === 'stop' ? (
              'While it is stopped it records nothing. Its events, alerts and assessments stay, and you can start it again.'
            ) : template ? (
              'The honeypot, its password and its own log files are deleted. Its events, alerts and assessments stay. This cannot be undone.'
            ) : (
              <>
                It is stopped and no longer listed. Its events, alerts and assessments stay. It belongs to the
                laboratory, so only the command <code className="font-mono text-[13.5px]">register-lab</code> in the
                assurance guide lists it again.
              </>
            )}
          </p>
          <div className="mt-3.5 flex flex-wrap gap-2.5">
            <Button
              aria-disabled={busy}
              onClick={() => {
                void request(asking);
              }}
            >
              {asking === 'stop' ? 'Stop honeypot' : 'Remove honeypot'}
            </Button>
            <Button
              variant="outline"
              size="lg"
              aria-disabled={busy}
              onClick={() => {
                if (!busy) close();
              }}
            >
              {asking === 'stop' ? 'Keep it running' : 'Keep it'}
            </Button>
          </div>
        </section>
      )}
      {error && (
        <p role="alert" className="text-sm text-failed">
          {error}
        </p>
      )}
      <div role="status" className="empty:hidden">
        {operation && <OperationState operation={operation} />}
      </div>
    </div>
  );
}

/** Creations, and removals that just ended, have no honeypot in the list to be shown with. */
export function OtherOperations({
  operations: { items, followed, error },
  removed,
}: {
  operations: Operations;
  removed: RemovedHoneypot[];
}): ReactNode {
  const creation = items.find(({ action }) => action === 'create'),
    recent =
      creation &&
      (unfinished(creation) ||
        (creation.state === 'succeeded'
          ? followed.has(creation.operationId)
          : Date.now() - Date.parse(creation.requestedAt) < DAY));
  const removal = items.find(
      ({ operationId, action, state }) => action === 'remove' && state === 'succeeded' && followed.has(operationId),
    ),
    left =
      creation &&
      items.some(
        ({ action, state, instanceId }) =>
          action === 'remove' && state === 'succeeded' && instanceId === creation.instanceId,
      ),
    removedName = removed.find(({ instanceId }) => instanceId === removal?.instanceId)?.name;
  return (
    <>
      {error}
      {[
        recent && !left && { operation: creation, name: creation.name ?? 'New honeypot' },
        removal && { operation: removal, name: removedName ?? removal.instanceId },
      ].map(
        (one) =>
          one && (
            <Card key={one.operation.operationId} aria-label={one.name} className="grid gap-3.5">
              <DisplayTitle>{one.name}</DisplayTitle>
              <div role="status">
                <OperationState operation={one.operation} />
              </div>
            </Card>
          ),
      )}
    </>
  );
}

const NAME = /^[a-zA-Z0-9][a-zA-Z0-9 ._()-]{0,59}$/;
export function NewHoneypot({ onClose }: { onClose: () => void }): ReactNode {
  const query = useHoneypotTemplates(),
    { busy, error, send } = useRequest(),
    [template, setTemplate] = useState(''),
    [name, setName] = useState(''),
    [checked, setChecked] = useState(false),
    heading = useRef<HTMLHeadingElement>(null),
    id = useId();
  useEffect(() => {
    heading.current?.focus();
  }, []);
  const entered = name.trim(),
    wrongName = !entered
      ? 'Enter a name.'
      : NAME.test(entered)
        ? null
        : 'Start with a letter or number. Then use letters, numbers, spaces and . _ ( ) - only.';
  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setChecked(true);
    if (template && !wrongName && !busy && (await send(() => api.createHoneypot(template, entered)))) onClose();
  };
  return (
    <Card aria-labelledby={`${id}-title`}>
      <h2
        id={`${id}-title`}
        ref={heading}
        tabIndex={-1}
        className="font-display text-[22px] leading-tight font-[650] outline-none"
      >
        New honeypot
      </h2>
      <QueryView query={query} loading="mt-4 h-64">
        {({ items, limit, used }) =>
          used >= limit ? (
            <p className="mt-2 max-w-[70ch] text-text-muted">
              {limit} honeypots were already added, which is the most that this computer can run beside the laboratory.
              Remove one of them first. Its events stay.
            </p>
          ) : (
            <form
              noValidate
              className="mt-1.5 grid gap-5"
              onSubmit={(event) => {
                void submit(event);
              }}
            >
              <p className="max-w-[70ch] text-text-muted">
                It gets its own closed network and password. Its events, alerts and checks work like those of the
                others.
              </p>
              <div>
                <div
                  role="radiogroup"
                  aria-label="Template"
                  aria-describedby={`${id}-template`}
                  className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,250px),1fr))] gap-3"
                >
                  {items.map((one) => (
                    <label
                      key={one.key}
                      className="flex cursor-pointer items-start gap-3 rounded-[10px] border border-line-strong p-4 hover:bg-selected has-checked:border-text has-checked:bg-page has-focus-visible:outline-2 has-focus-visible:outline-offset-2"
                    >
                      <input
                        type="radio"
                        name={`${id}-choice`}
                        value={one.key}
                        checked={template === one.key}
                        onChange={() => {
                          setTemplate(one.key);
                        }}
                        className="mt-1 size-[18px] shrink-0 accent-text"
                      />
                      <span className="min-w-0">
                        <span className="block font-semibold">{one.title}</span>
                        <span className="mt-0.5 block text-sm text-text-muted">{one.description}</span>
                      </span>
                    </label>
                  ))}
                </div>
                <p
                  id={`${id}-template`}
                  role={checked && !template ? 'alert' : undefined}
                  className="mt-1.5 text-sm text-failed empty:hidden"
                >
                  {checked && !template && 'Choose a template.'}
                </p>
              </div>
              <div className="max-w-md">
                <Field label="Name">
                  <Input
                    value={name}
                    maxLength={60}
                    autoComplete="off"
                    spellCheck={false}
                    aria-invalid={checked && wrongName !== null}
                    aria-describedby={`${id}-name`}
                    onChange={(event) => {
                      setName(event.target.value);
                    }}
                  />
                </Field>
                <p
                  id={`${id}-name`}
                  role={checked && wrongName ? 'alert' : undefined}
                  className={cn('mt-1.5 text-sm', checked && wrongName ? 'text-failed' : 'text-text-muted')}
                >
                  {checked && wrongName ? wrongName : 'Shown on every page. Visitors never see it.'}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-x-4 gap-y-2.5">
                <Button type="submit" aria-disabled={busy}>
                  Create honeypot
                </Button>
                <Button variant="outline" size="lg" onClick={onClose}>
                  Cancel
                </Button>
                <span className="text-sm text-text-muted">
                  {used} of {limit} added honeypots exist.
                </span>
              </div>
              {error && (
                <p role="alert" className="text-sm text-failed">
                  {error}
                </p>
              )}
            </form>
          )
        }
      </QueryView>
    </Card>
  );
}
