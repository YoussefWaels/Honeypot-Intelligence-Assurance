import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { api, ApiError, errorMessage } from '@/api/client';
import { useDetectionSettings, useSettingsHistory } from '@/api/queries';
import type { DetectionSettings, RuleRevision } from '@/api/types';
import { DataTable, type Column } from '@/components/data-table';
import { Facts, PageHeader } from '@/components/page';
import { QueryView } from '@/components/states';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Card, CardTitle } from '@/components/ui/card';
import { Field, Input } from '@/components/ui/field';
import { formatWindow } from '@/lib/time';

export function DetectionSettingsPage(): ReactNode {
  const query = useDetectionSettings();
  return <><nav aria-label="Breadcrumb"><Link to="/alerts" className="rounded text-sm text-accent-foreground hover:underline">All alerts</Link></nav>
    <PageHeader title="Detection settings" subtitle="When repeated failed logins raise an alert" />
    <Card><CardTitle className="mb-2">Current rule</CardTitle><QueryView query={query}>{(settings) => <><p className="text-sm text-subtle">{settings.rule.explanation}</p><Facts items={[
      ['Rule', settings.rule.title], ['State', settings.enabled ? 'On' : 'Off, so no alerts are raised'], ['Threshold', `${settings.threshold} failed logins`], ['Time window', formatWindow(settings.windowSeconds)], ['In use since', <Time value={settings.createdAt} both />]]} /></>}</QueryView></Card>
    {query.data && !query.isError && <SettingsForm current={query.data} />}
    <Card><CardTitle className="mb-3">Revision history</CardTitle><QueryView query={useSettingsHistory()}>{({ items }) => <><DataTable label="Revision history" columns={columns(items[0]?.revisionId)} rows={items} rowKey={(revision) => revision.revisionId} />{items.length >= 50 && <p className="mt-3 text-sm text-muted-foreground">Only the latest 50 revisions are shown.</p>}</>}</QueryView></Card></>;
}
const columns = (current: string | undefined): Column<RuleRevision>[] => [
  { header: 'In use since', cell: (revision) => <Time value={revision.createdAt} /> },
  { header: 'Threshold', cell: (revision) => `${revision.threshold} failed logins`, className: 'whitespace-nowrap' },
  { header: 'Time window', cell: (revision) => formatWindow(revision.windowSeconds), className: 'whitespace-nowrap' },
  { header: 'State', cell: (revision) => revision.enabled ? 'On' : 'Off' },
  { header: 'Revision', cell: (revision) => <span className="font-mono text-xs">{revision.revisionId}</span>, className: 'whitespace-nowrap' },
  { header: 'Use', cell: (revision) => revision.revisionId === current ? <span className="font-medium">Current</span> : 'Replaced', className: 'w-full' },
];

const LIMITS = { threshold: [2, 100], windowSeconds: [1, 86_400] } as const;
type Name = keyof typeof LIMITS;
const NAMES: Record<Name, string> = { threshold: 'Failed logins', windowSeconds: 'Time window in seconds' };
const wrong = (name: Name, text: string): string | null => {
  const [least, most] = LIMITS[name], value = Number(text);
  return /^\d{1,6}$/.test(text.trim()) && value >= least && value <= most ? null : `Enter a whole number from ${least} to ${most.toLocaleString()}.`;
};
type Message = { tone: 'good' | 'bad'; text: string };

function SettingsForm({ current }: { current: DetectionSettings }): ReactNode {
  const queries = useQueryClient(), [values, setValues] = useState({ threshold: String(current.threshold), windowSeconds: String(current.windowSeconds) }), [errors, setErrors] = useState<Partial<Record<Name, string>>>({});
  // The revision that the person saw when reviewing. If another one is in use by then, the server refuses the change.
  const [base, setBase] = useState<DetectionSettings | null>(null), [message, setMessage] = useState<Message | null>(null), [busy, setBusy] = useState(false), confirm = useRef<HTMLHeadingElement>(null), review = useRef<HTMLButtonElement>(null), id = useId();
  useEffect(() => { if (base) confirm.current?.focus(); }, [base]);
  const next = { threshold: Number(values.threshold), windowSeconds: Number(values.windowSeconds) };
  const start = (): void => {
    const found = Object.fromEntries((Object.keys(LIMITS) as Name[]).flatMap((name) => { const error = wrong(name, values[name]); return error ? [[name, error]] : []; }));
    setErrors(found); setMessage(null);
    if (Object.keys(found).length) return;
    if (next.threshold === current.threshold && next.windowSeconds === current.windowSeconds) setMessage({ tone: 'bad', text: 'These values are already in use. Nothing was saved.' });
    else setBase(current);
  };
  const close = (result: Message | null): void => { setBase(null); setMessage(result); review.current?.focus(); };
  const save = async (): Promise<void> => {
    if (!base || busy) return;
    setBusy(true);
    try {
      queries.setQueryData(['detection-settings'], await api.saveSettings({ baseRevisionId: base.revisionId, enabled: base.enabled, ...next }));
      close({ tone: 'good', text: 'Saved. Events analysed from now on use these settings.' });
    } catch (error) {
      close({ tone: 'bad', text: error instanceof ApiError && error.code === 'settings_changed' ? 'Not saved: the settings were changed by someone else in the meantime. The current rule above is up to date and your values are still here. Review them again.'
        : error instanceof ApiError && error.code === 'unreachable' ? 'The server did not answer, so it is not known whether the change was saved. Check the current rule above before trying again.' : `Not saved. ${errorMessage(error)}` });
    } finally { setBusy(false); void queries.invalidateQueries({ queryKey: ['detection-settings'] }); }
  };
  return <Card><CardTitle>Change settings</CardTitle><p className="mt-1 mb-4 text-sm text-muted-foreground">Changes affect new analysis only. Existing alerts stay as they are, and past events are not checked again.</p>
    <form noValidate onSubmit={(event) => { event.preventDefault(); if (!base) start(); }}><div className="flex flex-wrap items-start gap-x-4 gap-y-3">{(Object.keys(LIMITS) as Name[]).map((name) => <div key={name} className="w-56"><Field label={NAMES[name]}><Input inputMode="numeric" autoComplete="off" maxLength={6} readOnly={base !== null} value={values[name]} aria-invalid={Boolean(errors[name])} aria-describedby={`${id}-${name}`}
        onChange={(event) => { setValues({ ...values, [name]: event.target.value }); }} /></Field><p id={`${id}-${name}`} role={errors[name] ? 'alert' : undefined} className={errors[name] ? 'mt-1 text-sm text-danger' : 'mt-1 text-xs text-muted-foreground'}>{errors[name] ?? `${LIMITS[name][0]} to ${LIMITS[name][1].toLocaleString()}`}</p></div>)}</div>
      <Button ref={review} type="submit" className="mt-4 aria-disabled:cursor-not-allowed aria-disabled:opacity-50" aria-disabled={base !== null}>Review changes</Button></form>
    {base && <section aria-labelledby={`${id}-confirm`} className="mt-4 rounded-md border border-warning/60 p-4 text-sm"><h3 id={`${id}-confirm`} ref={confirm} tabIndex={-1} className="font-semibold outline-none">Save these settings?</h3>
      <Facts items={[['Threshold', <Change from={`${base.threshold} failed logins`} to={`${next.threshold} failed logins`} />], ['Time window', <Change from={formatWindow(base.windowSeconds)} to={formatWindow(next.windowSeconds)} />]]} />
      <p className="mt-2 text-subtle">{next.threshold < base.threshold || next.windowSeconds > base.windowSeconds ? 'A lower threshold or a longer window can raise more alerts. ' : ''}{next.threshold > base.threshold || next.windowSeconds < base.windowSeconds ? 'A higher threshold or a shorter window can miss slower attempts. ' : ''}The change applies to events analysed after saving.</p>
      <div className="mt-4 flex gap-3"><Button aria-disabled={busy} onClick={() => { void save(); }}>{busy ? 'Saving' : 'Save settings'}</Button><Button variant="outline" aria-disabled={busy} onClick={() => { if (!busy) close(null); }}>Cancel</Button></div></section>}
    <p role={message?.tone === 'bad' ? 'alert' : 'status'} className={message ? `mt-4 text-sm ${message.tone === 'bad' ? 'text-danger' : 'text-foreground'}` : 'sr-only'}>{message?.text}</p></Card>;
}
const Change = ({ from, to }: { from: string; to: string }): ReactNode => from === to ? <>{to}, unchanged</> : <><span className="text-muted-foreground">{from}, changes to </span><strong className="font-semibold">{to}</strong></>;
