import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { api, ApiError, errorMessage } from '@/api/client';
import { RETENTION_KEY, useRetention } from '@/api/queries';
import type { Retention } from '@/api/types';
import { Facts, PageHeader } from '@/components/page';
import { QueryView } from '@/components/states';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Card, CardTitle } from '@/components/ui/card';
import { units } from '@/lib/time';

export function SettingsPage(): ReactNode {
  return (
    <>
      <PageHeader title="Settings" subtitle="How long captured events are kept." />
      <QueryView query={useRetention()} loading="h-[30rem]">
        {(data) => (
          <div className="flex flex-wrap items-start gap-5">
            <Card className="flex-[999_1_460px]">
              <CardTitle>Automatic deletion of old events</CardTitle>
              <RetentionForm data={data} />
            </Card>
            <Card className="flex-[1_1_320px]">
              <CardTitle className="mb-2">Stored now</CardTitle>
              <Facts
                items={[
                  [
                    'Events',
                    <>
                      <span className="block font-semibold">{data.stored.toLocaleString()}</span>
                      <span className="text-sm text-text-muted">
                        {data.protected.toLocaleString()} of them support an alert and are always kept.
                      </span>
                    </>,
                  ],
                  [
                    'Last deletion',
                    data.lastRun ? (
                      <>
                        {units(data.lastRun.deleted, 'event')} deleted, <Time value={data.lastRun.finishedAt} short />
                      </>
                    ) : (
                      'Nothing was deleted automatically yet.'
                    ),
                  ],
                ]}
              />
              <h3 className="mt-5 font-semibold">What stays</h3>
              <ul className="mt-1.5 grid list-disc gap-1.5 pl-5 text-text-muted">
                <li>Alerts and the events that support them</li>
                <li>Assessments, settings and honeypots</li>
                <li>
                  Older backups, and the log files of the honeypots themselves, which can still contain deleted events
                </li>
              </ul>
            </Card>
          </div>
        )}
      </QueryView>
    </>
  );
}

type Message = { bad: boolean; text: string };
const period = (keepDays: number | null): string => (keepDays === null ? 'Forever' : `${keepDays} days`);
function RetentionForm({ data: { current, options } }: { data: Retention }): ReactNode {
  const queries = useQueryClient(),
    [chosen, setChosen] = useState<number | null | undefined>(undefined),
    [asking, setAsking] = useState(false),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState<Message | null>(null),
    heading = useRef<HTMLHeadingElement>(null),
    button = useRef<HTMLButtonElement>(null),
    id = useId();
  const keepDays = chosen === undefined ? current.keepDays : chosen,
    count = options.find((option) => option.keepDays === keepDays)?.events ?? 0;
  useEffect(() => {
    if (asking) heading.current?.focus();
  }, [asking]);
  const close = (result: Message | null): void => {
    setAsking(false);
    setMessage(result);
    button.current?.focus();
  };
  const save = async (): Promise<void> => {
    if (busy) return;
    setBusy(true);
    try {
      const saved = await api.saveRetention(current.revisionId, keepDays);
      queries.setQueryData<Retention>(RETENTION_KEY, (old) => old && { ...old, current: saved });
      setChosen(undefined);
      close({
        bad: false,
        text:
          keepDays === null
            ? 'Saved. Nothing more is deleted automatically.'
            : `Saved. Events older than ${keepDays} days are deleted within about a minute, and then once a day.`,
      });
    } catch (error) {
      close({
        bad: true,
        text:
          error instanceof ApiError && error.code === 'settings_changed'
            ? 'Not saved: the setting was changed by someone else in the meantime. The numbers are now up to date. Check them again.'
            : error instanceof ApiError && error.code === 'unreachable'
              ? 'The server did not answer, so it is not known whether the change was saved. Refresh before trying again.'
              : `Not saved. ${errorMessage(error)}`,
      });
    } finally {
      setBusy(false);
      void queries.invalidateQueries({ queryKey: RETENTION_KEY });
    }
  };
  const start = (): void => {
    if (asking || busy) return;
    setMessage(null);
    if (keepDays === current.keepDays)
      setMessage({ bad: false, text: 'This is already the setting. Nothing was changed.' });
    else if (keepDays === null) void save();
    else setAsking(true);
  };
  return (
    <form
      className="mt-1.5 grid gap-5"
      onSubmit={(event) => {
        event.preventDefault();
        start();
      }}
    >
      <p className="max-w-[70ch] text-text-muted">
        Events that are older than the chosen time are deleted once a day. The age counts from when an event was
        received.
      </p>
      <div role="radiogroup" aria-label="Keep events for" className="overflow-hidden rounded-[10px] border">
        {[{ keepDays: null, events: 0 }, ...options].map((option) => (
          <label
            key={period(option.keepDays)}
            className="flex min-h-12 cursor-pointer items-center gap-3 px-4 py-2.5 not-first:border-t hover:bg-selected has-checked:bg-page has-focus-visible:outline-2 has-focus-visible:-outline-offset-2"
          >
            <input
              type="radio"
              name={`${id}-choice`}
              checked={keepDays === option.keepDays}
              onChange={() => {
                if (!busy) {
                  setChosen(option.keepDays);
                  setAsking(false);
                  setMessage(null);
                }
              }}
              className="size-[18px] shrink-0 accent-text"
            />
            <span className="font-semibold">{period(option.keepDays)}</span>
            <span className="ml-auto text-right text-sm text-text-muted">
              {option.keepDays === null
                ? 'Deletes nothing'
                : option.events
                  ? `Would delete ${units(option.events, 'event')} now`
                  : 'Would delete nothing now'}
            </span>
          </label>
        ))}
      </div>
      <Button ref={button} type="submit" aria-disabled={busy || asking} className="justify-self-start">
        Save
      </Button>
      {asking && (
        <section
          aria-labelledby={`${id}-confirm`}
          className="rounded-[10px] border border-[#6f8f98] bg-page px-[18px] py-4"
        >
          <h3 id={`${id}-confirm`} ref={heading} tabIndex={-1} className="font-semibold outline-none">
            Delete events older than {keepDays} days?
          </h3>
          <p className="mt-1.5 text-text-muted">
            {count ? (
              <>
                <strong className="font-semibold text-text">{units(count, 'event')}</strong> would be deleted within
                about a minute.
              </>
            ) : (
              'No event is that old yet.'
            )}{' '}
            After that, older events are deleted once a day. Deleted events cannot be restored here.
          </p>
          <div className="mt-3.5 flex flex-wrap gap-2.5">
            <Button
              aria-disabled={busy}
              onClick={() => {
                void save();
              }}
            >
              {busy ? 'Saving' : 'Delete old events'}
            </Button>
            <Button
              variant="outline"
              size="lg"
              aria-disabled={busy}
              onClick={() => {
                if (!busy) {
                  setChosen(undefined);
                  close(null);
                }
              }}
            >
              Keep current setting
            </Button>
          </div>
        </section>
      )}
      <p role={message?.bad ? 'alert' : 'status'} className={message ? (message.bad ? 'text-failed' : '') : 'sr-only'}>
        {message?.text}
      </p>
    </form>
  );
}
