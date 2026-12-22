import { useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { api, errorMessage } from '@/api/client';
import { useEvent, useHoneypotName } from '@/api/queries';
import type { EventDetails, EventSummary } from '@/api/types';
import { eventsLink } from '@/lib/search';
import { formatClock, formatDay } from '@/lib/time';
import { Captured, None, visibleText } from './captured';
import { TestLabel } from './filters';
import { Facts } from './page';
import { QueryView } from './states';
import { Time, useZone } from './time';
import { Button } from './ui/button';
import { Sheet } from './ui/sheet';

const link = 'rounded font-medium text-accent-foreground hover:underline';
export interface Listing { events: EventSummary[]; onOpen: (id: string) => void }
export const ViewButton = ({ event, onOpen }: { event: Pick<EventSummary, 'eventId' | 'time'>; onOpen: Listing['onOpen'] }): ReactNode => <Button variant="outline" size="sm" aria-haspopup="dialog" aria-label={`View details of the event at ${event.time}`} onClick={() => { onOpen(event.eventId); }}>View</Button>;
/** The events in the order given, under the day they happened in the chosen time zone. */
export function Timeline({ events, onOpen }: Listing): ReactNode {
  const { zone } = useZone(), name = useHoneypotName(), days = Map.groupBy(events, (event) => formatDay(event.time, zone));
  return <div className="space-y-6">{[...days].map(([day, items]) => <section key={day} aria-label={day}><h2 className="mb-3 text-sm font-semibold">{day}</h2>
    <ol className="ml-1 border-l">{items.map((event) => <li key={event.eventId} className="relative flex items-start gap-4 py-2.5 pl-6"><span aria-hidden className="absolute top-4.5 -left-[5px] size-2.5 rounded-full border-2 border-card bg-info" />
      <div className="flex min-w-0 flex-1 flex-col gap-x-4 gap-y-0.5 sm:flex-row"><time dateTime={event.time} className="w-16 shrink-0 text-sm tabular-nums text-subtle">{formatClock(event.time, zone)}</time>
      <div className="min-w-0 flex-1 text-sm max-sm:w-full"><p className="flex flex-wrap items-center gap-2 font-medium"><Captured value={event.eventType} />{event.testActivity && <TestLabel />}</p>
        <dl className="mt-0.5 flex flex-wrap gap-x-5 gap-y-0.5 text-muted-foreground">{([['Honeypot', name(event.instanceId)], ['Source', <Captured value={event.sourceIp} />], ['Service', <Captured value={event.service} />]] as const).map(([term, value]) => <div key={term} className="flex gap-1.5"><dt>{term}</dt><dd className="text-subtle">{value}</dd></div>)}</dl>
        {event.message && <Captured value={event.message} truncate className="mt-0.5 text-muted-foreground" />}</div></div>
      <ViewButton event={event} onOpen={onOpen} /></li>)}</ol></section>)}</div>;
}

const address = (ip: string | null, port: number | null): ReactNode => ip === null && port === null ? <None /> : <>{ip === null ? 'Address not available' : <Captured value={ip} />}{port !== null && `, port ${port}`}</>;
/** Opened over the page that lists the event. */
export function EventSheet({ id, includeTestActivity, onClose }: { id: string; includeTestActivity: boolean; onClose: () => void }): ReactNode {
  return <Sheet title="Event details" onClose={onClose}><EventView key={id} id={id} includeTestActivity={includeTestActivity} /></Sheet>;
}
function EventView({ id, includeTestActivity }: { id: string; includeTestActivity: boolean }): ReactNode {
  const name = useHoneypotName();
  return <QueryView query={useEvent(id)}>{(event) => <div className="space-y-6"><Facts items={[
    ['Source time', <Time value={event.occurredAt} both />], ['Received', <Time value={event.receivedAt} both />], ['Honeypot', `${name(event.instanceId)} (${event.instanceId}, ${event.honeypotType})`],
    ['Category', event.category], ['Event type', <Captured value={event.eventType} />], ['Service', <Captured value={event.service} />],
    ['Source', address(event.sourceIp, event.sourcePort)], ['Destination', address(event.destinationIp, event.destinationPort)], ['Session', <Captured value={event.sessionId} />],
    ['Test activity', event.testActivity ? 'Yes, from a known test' : 'No'], ['Message', <Captured value={event.message} />]]} />
    <RelatedLinks event={event} includeTestActivity={includeTestActivity || event.testActivity} />
    <section><h3 className="mb-2 text-sm font-semibold">Recorded attributes</h3><p className="mb-2 text-xs text-muted-foreground">Shown as plain text. Values that look like passwords are masked.</p><Text>{JSON.stringify(event.attributes, null, 2) ?? 'Not available'}</Text></section>
    <RawEvent id={id} /></div>}</QueryView>;
}
const Text = ({ children }: { children: string }): ReactNode => <pre tabIndex={0} className="max-h-96 overflow-auto rounded-md border bg-background p-3 font-mono text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">{visibleText(children)}</pre>;

function RelatedLinks({ event, includeTestActivity }: { event: EventDetails; includeTestActivity: boolean }): ReactNode {
  const related = (by: 'source' | 'session') => eventsLink({ period: 'all', view: 'timeline', order: 'oldest', includeTestActivity, related: { eventId: event.eventId, by } });
  return <section><h3 className="mb-2 text-sm font-semibold">Related alerts</h3>
    {event.alerts.length ? <ul className="space-y-1 text-sm">{event.alerts.map((alert) => <li key={alert.alertId}><Link to={`/alerts/${alert.alertId}`} className={link}>{alert.rule.title}</Link> <span className="text-muted-foreground">detected <Time value={alert.detectedAt} /></span></li>)}</ul>
      : <p className="text-sm text-muted-foreground">No alert uses this event.</p>}
    <h3 className="mt-6 mb-2 text-sm font-semibold">Related activity</h3>
    {event.sourceIp || event.sessionId ? <><ul className="space-y-1 text-sm">{event.sourceIp && <li><Link {...related('source')} className={link}>Events from the same source IP</Link></li>}{event.sessionId && <li><Link {...related('session')} className={link}>Events in the same session</Link></li>}</ul>
      <p className="mt-2 text-xs text-muted-foreground">Related does not mean the same attacker. Addresses can be shared or change.</p></> : <p className="text-sm text-muted-foreground">Not available: this event has no source IP or session.</p>}</section>;
}

/** Loaded only on request, and only once, because the server logs each view. It is forgotten when hidden or closed. */
function RawEvent({ id }: { id: string }): ReactNode {
  const [state, setState] = useState<{ text?: string; error?: string; busy?: boolean }>({});
  const shown = state.text !== undefined;
  const toggle = async (): Promise<void> => {
    if (state.busy) return;
    if (shown) { setState({}); return; }
    setState({ busy: true });
    try { setState({ text: (await api.rawEvent(id)).rawEvent }); } catch (error) { setState({ error: errorMessage(error) }); }
  };
  return <section><h3 className="mb-2 text-sm font-semibold">Original raw event</h3>
    <p className="mb-3 rounded-md border border-warning/60 p-3 text-sm text-subtle">The original text is not masked. It can contain captured user names and passwords. Each view is logged.</p>
    {state.error && <p role="alert" className="mb-3 text-sm text-danger">{state.error}</p>}
    <Button variant="outline" aria-expanded={shown} aria-disabled={state.busy} onClick={() => { void toggle(); }}>{state.busy ? 'Loading' : shown ? 'Hide raw event' : 'Show raw event'}</Button>
    {shown && <div className="mt-3"><Text>{state.text!}</Text></div>}</section>;
}
