import { X } from 'lucide-react';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { api, errorMessage } from '@/api/client';
import { useEvent, useHoneypotName } from '@/api/queries';
import type { EventDetails, EventSummary } from '@/api/types';
import { eventTypeName, serviceName } from '@/lib/event-types';
import { eventsLink, sourceLink } from '@/lib/search';
import { formatClock, formatDay } from '@/lib/time';
import { cn } from '@/lib/utils';
import { Captured, None, visibleText } from './captured';
import { TestLabel } from './filters';
import { Mark } from './honeypot';
import { Facts } from './page';
import { QueryView } from './states';
import { Time, useZone } from './time';
import { Button, buttonVariants } from './ui/button';
import { Sheet } from './ui/sheet';

export interface Listing {
  events: EventSummary[];
  onOpen: (id: string) => void;
  selected?: string | null;
}
export const EventType = ({ value }: { value: string | null }): ReactNode =>
  value ? (
    <bdi dir="ltr" title={visibleText(value)}>
      {eventTypeName(value)}
    </bdi>
  ) : (
    <None />
  );
export const Service = ({ value }: { value: string | null }): ReactNode =>
  value ? <bdi dir="ltr">{serviceName(value)}</bdi> : <None />;
export const ViewButton = ({
  event,
  onOpen,
}: {
  event: Pick<EventSummary, 'eventId' | 'time'>;
  onOpen: Listing['onOpen'];
}): ReactNode => (
  <button
    type="button"
    data-view={event.eventId}
    className="link min-h-9 px-1"
    aria-label={`View details of the event at ${event.time}`}
    onClick={() => {
      onOpen(event.eventId);
    }}
  >
    View
  </button>
);
/** The events in the order given, under the day they happened in the chosen time zone. */
export function Timeline({ events, onOpen, selected }: Listing): ReactNode {
  const { zone } = useZone(),
    days = Map.groupBy(events, (event) => formatDay(event.time, zone));
  return (
    <div className="px-5 pt-1 pb-4">
      {[...days].map(([day, items]) => (
        <section key={day} aria-label={day}>
          <h2 className="pt-[18px] pb-2.5 text-[17px] leading-[1.3] font-semibold">{day}</h2>
          <ol className="ml-1 border-l-2">
            {items.map((event) => (
              <li
                key={event.eventId}
                className={cn(
                  'flex items-center gap-3 rounded-r-[6px] py-[5px] pr-2',
                  event.eventId === selected ? 'bg-selected' : 'hover:bg-panel-hover',
                )}
              >
                <Mark type={event.honeypotType} className="-ml-[7px] size-3 rounded-[4px] ring-[3px] ring-panel" />
                <time dateTime={event.time} className="shrink-0 self-start pt-1.5 text-text-muted tabular-nums">
                  {formatClock(event.time, zone)}
                </time>
                <div className="min-w-0 flex-1">
                  <p className="[overflow-wrap:anywhere]">
                    <span className="font-[550]">
                      <EventType value={event.eventType} />
                    </span>{' '}
                    <span className="text-text-muted">
                      on <HoneypotLabel id={event.instanceId} />
                      {event.service && (
                        <>
                          , <Service value={event.service} />
                        </>
                      )}
                      , from
                    </span>{' '}
                    <Captured value={event.sourceIp} className="font-mono text-[13.5px]" />
                    {event.testActivity && (
                      <>
                        {' '}
                        <TestLabel />
                      </>
                    )}
                  </p>
                  {event.message && <Captured value={event.message} truncate className="text-sm text-text-muted" />}
                </div>
                <ViewButton event={event} onOpen={onOpen} />
              </li>
            ))}
          </ol>
        </section>
      ))}
    </div>
  );
}
const HoneypotLabel = ({ id }: { id: string }): ReactNode => useHoneypotName()(id);

const address = (ip: string | null, port: number | null): ReactNode =>
  ip === null && port === null ? (
    <None />
  ) : (
    <>
      {ip === null ? 'Address not available' : <Captured value={ip} />}
      {port !== null && `, port ${port}`}
    </>
  );
/** Opened over the page that lists the event. */
export function EventSheet({
  id,
  includeTestActivity,
  onClose,
}: {
  id: string;
  includeTestActivity: boolean;
  onClose: () => void;
}): ReactNode {
  return (
    <Sheet title="Event details" onClose={onClose}>
      <EventView key={id} id={id} includeTestActivity={includeTestActivity} />
    </Sheet>
  );
}
/** Shown beside the list. Closing it returns the focus to the row that opened it. */
export function EventPanel({
  id,
  includeTestActivity,
  onClose,
}: {
  id: string;
  includeTestActivity: boolean;
  onClose: () => void;
}): ReactNode {
  const panel = useRef<HTMLElement>(null);
  useEffect(() => {
    panel.current?.focus({ preventScroll: true });
    panel.current?.scrollIntoView?.({ block: 'nearest' });
  }, [id]);
  const close = (): void => {
    const view = document.querySelector<HTMLElement>(`[data-view="${CSS.escape(id)}"]`);
    onClose();
    (view ?? document.querySelector<HTMLElement>('main'))?.focus();
  };
  return (
    <aside
      ref={panel}
      tabIndex={-1}
      aria-label="Event details"
      onKeyDown={(event) => {
        if (event.key === 'Escape') {
          event.stopPropagation();
          close();
        }
      }}
      className="min-w-0 rounded-card border bg-panel p-5 outline-none wide:w-[350px] wide:shrink-0"
    >
      <div className="mb-3 flex items-start justify-between gap-3">
        <h2 className="font-display text-[21px] leading-tight font-[650]">Event details</h2>
        <Button variant="outline" size="icon" aria-label="Close details" onClick={close}>
          <X aria-hidden />
        </Button>
      </div>
      <EventView key={id} id={id} includeTestActivity={includeTestActivity} />
    </aside>
  );
}
/** Text that the honeypot recorded under one of these names. The server has already masked passwords. */
function recorded(attributes: unknown, ...names: string[]): string | null {
  const own = (value: unknown): Record<string, unknown> =>
      value !== null && typeof value === 'object' ? (value as Record<string, unknown>) : {},
    all = own(attributes),
    data = own(all.logdata);
  return (
    names.map((name) => all[name] ?? data[name]).find((value): value is string => typeof value === 'string') ?? null
  );
}
const mono = 'font-mono text-[13.5px]';
function EventView({ id, includeTestActivity }: { id: string; includeTestActivity: boolean }): ReactNode {
  const name = useHoneypotName();
  return (
    <QueryView query={useEvent(id)} loading="h-96">
      {(event) => {
        const extra = (
          [
            ['User name', recorded(event.attributes, 'username', 'USERNAME')],
            ['Password', recorded(event.attributes, 'password', 'PASSWORD')],
            ['Command', recorded(event.attributes, 'input')],
            ['Path', recorded(event.attributes, 'PATH')],
          ] as const
        ).filter(([, value]) => value !== null);
        return (
          <div className="grid gap-6">
            <Facts
              items={[
                [
                  'Event type',
                  <>
                    <EventType value={event.eventType} />
                    {event.eventType && (
                      <Captured value={event.eventType} className={cn(mono, 'block text-text-muted')} />
                    )}
                  </>,
                ],
                [
                  'Honeypot',
                  <>
                    <span className="inline-flex items-center gap-2">
                      <Mark type={event.honeypotType} />
                      {name(event.instanceId)}
                    </span>{' '}
                    <span className="text-text-muted">
                      ({event.instanceId}, {event.honeypotType})
                    </span>
                  </>,
                ],
                ['Source time', <Time value={event.occurredAt} both />],
                ['Received', <Time value={event.receivedAt} both />],
                ['Category', event.category],
                ['Service', <Service value={event.service} />],
                ['Source', address(event.sourceIp, event.sourcePort)],
                ['Destination', address(event.destinationIp, event.destinationPort)],
                ...extra.map(([label, value]): [string, ReactNode] => [
                  label,
                  <Captured value={value} className={mono} />,
                ]),
                ['Session', <Captured value={event.sessionId} className={mono} />],
                ['Test activity', event.testActivity ? 'Yes, from a known test' : 'No'],
                ['Message', <Captured value={event.message} />],
              ]}
            />
            <RelatedLinks event={event} includeTestActivity={includeTestActivity || event.testActivity} />
            <section className="border-t pt-4">
              <h3 className={heading}>Recorded attributes</h3>
              <p className="mt-1 mb-3 text-sm text-text-muted">
                Shown as plain text. Values that look like passwords are masked.
              </p>
              <Text>{JSON.stringify(event.attributes, null, 2) ?? 'Not available'}</Text>
            </section>
            <RawEvent id={id} />
          </div>
        );
      }}
    </QueryView>
  );
}
const heading = 'text-[15px] leading-[1.3] font-semibold';
const Text = ({ children }: { children: string }): ReactNode => (
  <pre
    tabIndex={0}
    className="max-h-96 overflow-auto rounded-control bg-[#0c1b20] p-3.5 font-mono text-xs leading-[1.6] whitespace-pre-wrap [overflow-wrap:anywhere]"
  >
    {visibleText(children)}
  </pre>
);

function RelatedLinks({
  event,
  includeTestActivity,
}: {
  event: EventDetails;
  includeTestActivity: boolean;
}): ReactNode {
  const related = (by: 'source' | 'session') =>
    eventsLink({
      period: 'all',
      view: 'timeline',
      order: 'oldest',
      includeTestActivity,
      related: { eventId: event.eventId, by },
    });
  const button = buttonVariants({ variant: 'outline' });
  return (
    <section className="border-t pt-4">
      <h3 className={heading}>Related activity</h3>
      {event.sourceIp || event.sessionId ? (
        <>
          <p className="mt-1 mb-3 text-sm text-text-muted">
            Related does not prove that it is the same attacker. Addresses can be shared or change.
          </p>
          <div className="flex flex-wrap gap-2">
            {event.sourceIp && (
              <Link {...related('source')} className={button}>
                Same source IP
              </Link>
            )}
            {event.sourceIp && (
              <Link
                {...sourceLink({ period: 'all', sourceIp: event.sourceIp, includeTestActivity })}
                className={button}
              >
                Summary of this source IP
              </Link>
            )}
            {event.sessionId && (
              <Link {...related('session')} className={button}>
                Same session
              </Link>
            )}
          </div>
        </>
      ) : (
        <p className="mt-1 text-sm text-text-muted">Not available: this event has no source IP or session.</p>
      )}
      <h3 className={cn(heading, 'mt-5')}>Related alerts</h3>
      {event.alerts.length ? (
        <ul className="mt-1 space-y-1">
          {event.alerts.map((alert) => (
            <li key={alert.alertId}>
              <Link to={`/alerts/${alert.alertId}`} className="link">
                {alert.rule.title}
              </Link>{' '}
              <span className="text-text-muted">
                detected <Time value={alert.detectedAt} />
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-1 text-sm text-text-muted">No alert uses this event as evidence.</p>
      )}
    </section>
  );
}

/** Loaded only on request, and only once, because the server logs each view. It is forgotten when hidden or closed. */
function RawEvent({ id }: { id: string }): ReactNode {
  const [state, setState] = useState<{ text?: string; error?: string; busy?: boolean }>({});
  const shown = state.text !== undefined;
  const toggle = async (): Promise<void> => {
    if (state.busy) return;
    if (shown) {
      setState({});
      return;
    }
    setState({ busy: true });
    try {
      setState({ text: (await api.rawEvent(id)).rawEvent });
    } catch (error) {
      setState({ error: errorMessage(error) });
    }
  };
  return (
    <section className="border-t pt-4">
      <h3 className={heading}>Original record</h3>
      <p className="mt-1 mb-3 text-sm text-text-muted">
        It is not masked and can contain passwords that attackers typed. Each view is logged.
      </p>
      {state.error && (
        <p role="alert" className="mb-3 text-sm text-failed">
          {state.error}
        </p>
      )}
      <Button
        variant="outline"
        aria-expanded={shown}
        aria-disabled={state.busy}
        onClick={() => {
          void toggle();
        }}
      >
        {state.busy ? 'Loading' : shown ? 'Hide original record' : 'Show original record'}
      </Button>
      {shown && (
        <div className="mt-3">
          <Text>{state.text!}</Text>
        </div>
      )}
    </section>
  );
}
