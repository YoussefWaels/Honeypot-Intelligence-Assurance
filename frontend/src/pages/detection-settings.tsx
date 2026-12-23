import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { api, ApiError, errorMessage } from '@/api/client';
import { useDetectionSettings, useSettingsHistory } from '@/api/queries';
import type { DetectionSettings } from '@/api/types';
import { Facts, PageHeader } from '@/components/page';
import { QueryView } from '@/components/states';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Card, CardTitle, DisplayTitle } from '@/components/ui/card';
import { Field, Input } from '@/components/ui/field';
import { formatWindow, units } from '@/lib/time';
import { AlertTabs } from './alerts';

export function DetectionSettingsPage(): ReactNode {
  const query = useDetectionSettings(), history = useSettingsHistory();
  return <><PageHeader title="Detection rule" subtitle="Decides when failed logins become an alert." actions={<AlertTabs />} />
    <div className="flex flex-wrap items-start gap-5"><Card className="grid flex-[999_1_460px] gap-5"><QueryView query={query} loading="h-80">{(settings) => <><div><DisplayTitle>{settings.rule.title}</DisplayTitle><p className="mt-1.5"><strong className="font-semibold">In use now:</strong> {settings.enabled ? `an alert is raised after ${settings.threshold} failed logins within ${formatWindow(settings.windowSeconds)}, from one source IP, on one Cowrie honeypot.` : 'the rule is switched off, so no alerts are raised.'}</p>
        <p className="mt-1.5 text-text-muted">{settings.rule.explanation}</p></div><SettingsForm current={settings} /></>}</QueryView></Card>
      <Card className="flex-[1_1_320px] overflow-hidden p-0"><CardTitle className="p-5 pb-3.5">Rule history</CardTitle><QueryView query={history} loading="m-5 h-32 w-auto">{({ items, truncated }) => <><ol aria-label="Rule history">{items.map((revision, index) => <li key={revision.revisionId} className="border-t px-5 py-[13px]"><div className="flex justify-between gap-3"><span className="font-semibold">{revision.threshold} failed logins in {units(revision.windowSeconds, 'second')}{!revision.enabled && ', switched off'}</span><span className={index ? 'text-text-muted' : 'font-semibold'}>{index ? 'Replaced' : 'In use'}</span></div>
        <p className="mt-0.5 text-sm text-text-muted">Since <Time value={revision.createdAt} short /></p><p className="mt-0.5 font-mono text-xs text-text-muted [overflow-wrap:anywhere]">{revision.revisionId}</p></li>)}</ol>{truncated && <p className="border-t px-5 py-3.5 text-text-muted">Only the latest {items.length} revisions are shown.</p>}</>}</QueryView></Card></div></>;
}

const LIMITS = { threshold: [2, 100], windowSeconds: [1, 86_400] } as const;
type Name = keyof typeof LIMITS;
const NAMES: Record<Name, string> = { threshold: 'Failed logins', windowSeconds: 'Within, in seconds' };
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
  const valid = !wrong('threshold', values.threshold) && !wrong('windowSeconds', values.windowSeconds);
  return <div className="grid gap-5">
    <form noValidate className="grid gap-5" onSubmit={(event) => { event.preventDefault(); if (!base) start(); }}><div className="flex flex-wrap items-start gap-4">{(Object.keys(LIMITS) as Name[]).map((name) => <div key={name} className="min-w-0 flex-[1_1_180px]"><Field label={NAMES[name]}><Input inputMode="numeric" autoComplete="off" maxLength={6} readOnly={base !== null} value={values[name]} aria-invalid={Boolean(errors[name])} aria-describedby={`${id}-${name}`}
        onChange={(event) => { setValues({ ...values, [name]: event.target.value }); }} /></Field><p id={`${id}-${name}`} role={errors[name] ? 'alert' : undefined} className={errors[name] ? 'mt-1.5 text-sm text-failed' : 'mt-1.5 text-sm text-text-muted'}>{errors[name] ?? `${LIMITS[name][0]} to ${LIMITS[name][1].toLocaleString()}`}</p></div>)}</div>
      {valid && <Picture {...next} />}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2.5"><Button ref={review} type="submit" aria-disabled={base !== null}>Save rule</Button><span className="min-w-0 flex-[1_1_16rem] text-text-muted">Changes affect new analysis only. Existing alerts stay as they are.</span></div></form>
    {base && <section aria-labelledby={`${id}-confirm`} className="rounded-[10px] border border-[#6f8f98] bg-page px-[18px] py-4"><h3 id={`${id}-confirm`} ref={confirm} tabIndex={-1} className="font-semibold outline-none">Change the rule to {next.threshold} failed logins within {units(next.windowSeconds, 'second')}?</h3>
      <Facts items={[['Failed logins', <Change from={`${base.threshold} failed logins`} to={`${next.threshold} failed logins`} />], ['Time window', <Change from={formatWindow(base.windowSeconds)} to={formatWindow(next.windowSeconds)} />]]} />
      <p className="mt-2 text-text-muted">{next.threshold < base.threshold || next.windowSeconds > base.windowSeconds ? 'Fewer failed logins or a longer time can raise more alerts. ' : ''}{next.threshold > base.threshold || next.windowSeconds < base.windowSeconds ? 'More failed logins or a shorter time can miss slower attempts. ' : ''}It applies to events analysed from now on. Past events are not checked again.</p>
      <div className="mt-3.5 flex flex-wrap gap-2.5"><Button aria-disabled={busy} onClick={() => { void save(); }}>{busy ? 'Saving' : 'Change rule'}</Button><Button variant="outline" size="lg" aria-disabled={busy} onClick={() => { if (!busy) close(null); }}>Keep current rule</Button></div></section>}
    <p role={message?.tone === 'bad' ? 'alert' : 'status'} className={message ? message.tone === 'bad' ? 'text-failed' : '' : 'sr-only'}>{message?.text}</p></div>;
}
/** That many failed logins, spread over the time window. */
function Picture({ threshold, windowSeconds }: { threshold: number; windowSeconds: number }): ReactNode {
  return <div><div role="img" aria-label={`${threshold} failed logins within ${units(windowSeconds, 'second')}`} className="relative h-[34px] rounded-[6px] bg-selected">{Array.from({ length: threshold }, (_, index) => <span key={index} className="absolute top-[11px] -ml-1.5 size-3 rounded-full bg-[#ffdc85]" style={{ left: `${3 + 94 * index / (threshold - 1)}%` }} />)}</div>
    <div aria-hidden className="mt-1.5 flex justify-between text-xs text-text-muted"><span>First failed login</span><span>{units(windowSeconds, 'second')} later</span></div></div>;
}
const Change = ({ from, to }: { from: string; to: string }): ReactNode => from === to ? <>{to}, unchanged</> : <><span className="text-text-muted">{from}, changes to </span><strong className="font-semibold">{to}</strong></>;
