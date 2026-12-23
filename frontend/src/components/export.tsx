import { Download, X } from 'lucide-react';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { api, errorMessage } from '@/api/client';
import type { EventPage } from '@/api/types';
import { toQuery, type EventSearch } from '@/lib/search';
import { units } from '@/lib/time';
import { useZone } from './time';
import { Button } from './ui/button';
import { Card } from './ui/card';

export const MAX_ROWS = 10_000;
const COLUMNS =
  'time_utc, instance_id, service, event_type, source_ip, source_port, session_id, username, password, command_or_path, test_activity';
/** The same form that the server uses. It has no filter values in it. */
const fileName = (): string => `hia-events-${new Date().toISOString().slice(0, 19).replaceAll(/[-:]/g, '')}Z.csv`;
function save(file: Blob): void {
  const link = document.createElement('a'),
    address = URL.createObjectURL(file);
  link.href = address;
  link.download = fileName();
  link.click();
  setTimeout(() => {
    URL.revokeObjectURL(address);
  }, 60_000);
}

/** `page` is undefined until the number of matching events is known. */
export function ExportPanel({
  search,
  page,
  onClose,
}: {
  search: EventSearch;
  page: Pick<EventPage, 'total' | 'totalIsMinimum'> | undefined;
  onClose: () => void;
}): ReactNode {
  const { zone } = useZone(),
    title = useRef<HTMLHeadingElement>(null),
    [state, setState] = useState<{ busy?: boolean; done?: string; error?: string }>({}),
    total = page?.total;
  useEffect(() => {
    title.current?.focus();
  }, []);
  // A message belongs to the filters it was given for.
  const filters = JSON.stringify(toQuery(search, zone));
  useEffect(() => {
    setState({});
  }, [filters]);
  const reason =
    total === undefined
      ? 'The number of matching events is not known yet.'
      : total === 0
        ? 'No event matches the filters, so there is nothing to download.'
        : total > MAX_ROWS
          ? `${page!.totalIsMinimum ? 'More than ' : ''}${total.toLocaleString()} events match, but one file holds at most ${MAX_ROWS.toLocaleString()}. Choose a shorter period or add a filter.`
          : null;
  const download = async (): Promise<void> => {
    if (state.busy || reason) return;
    setState({ busy: true });
    try {
      save(await api.exportEvents(toQuery(search, zone)));
      setState({ done: 'The file was created. Your browser saves it with your other downloads.' });
    } catch (error) {
      setState({ error: `No file was created. ${errorMessage(error)}` });
    }
  };
  return (
    <Card aria-label="Export CSV" className="grid gap-4 border-[#6f8f98]">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 ref={title} tabIndex={-1} className="font-display text-[21px] leading-tight font-[650] outline-none">
            {total === undefined
              ? 'Export events as CSV'
              : `Export ${page!.totalIsMinimum ? 'more than ' : ''}${units(total, 'event')} as CSV`}
          </h2>
          <p className="mt-1 text-text-muted">
            The file contains every event that matches the filters below, not only this page, in the order of the list.
          </p>
        </div>
        <Button variant="outline" size="icon" aria-label="Close export" onClick={onClose}>
          <X aria-hidden />
        </Button>
      </div>
      <dl className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,250px),1fr))] gap-x-7 gap-y-4 [&_dt]:font-semibold [&_dd]:mt-1">
        <div>
          <dt>Columns</dt>
          <dd className="font-mono text-[13px] leading-[1.7]">{COLUMNS}</dd>
        </div>
        <div>
          <dt>Passwords are masked</dt>
          <dd className="text-text-muted">
            By the same rules as on the pages. The column is kept, so you can see that a password was tried.
          </dd>
        </div>
        <div>
          <dt>Safe to open in Excel</dt>
          <dd className="text-text-muted">
            Text that Excel could run as a formula gets a leading apostrophe, and hidden characters are written out.
            Other values match the stored data.
          </dd>
        </div>
      </dl>
      {search.includeTestActivity && (
        <p className="rounded-[10px] border border-[#6f8f98] bg-page px-4 py-3">
          <strong className="font-semibold">Test activity is included.</strong> Test events have the value true in the
          test_activity column.
        </p>
      )}
      <div className="flex flex-wrap items-center gap-x-[18px] gap-y-3">
        <Button
          aria-disabled={state.busy || reason !== null}
          aria-describedby="export-note"
          onClick={() => {
            void download();
          }}
        >
          <Download aria-hidden />
          {state.busy ? 'Creating the file' : 'Download CSV'}
        </Button>
        <p id="export-note" className={reason ? 'min-w-0 flex-[1_1_16rem]' : 'text-text-muted'}>
          {reason ?? `Limit: ${MAX_ROWS.toLocaleString()} rows for each file.`}
        </p>
      </div>
      <p role={state.error ? 'alert' : 'status'} className={state.error ? 'text-failed' : state.done ? '' : 'sr-only'}>
        {state.error ?? state.done}
      </p>
    </Card>
  );
}
