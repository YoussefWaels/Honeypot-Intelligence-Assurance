import { FlaskConical, Info } from 'lucide-react';
import { useEffect, useId, useState, type ReactNode } from 'react';
import { useHoneypots } from '@/api/queries';
import { searchRange, type EventSearch } from '@/lib/search';
import { fromField, PERIODS, toField, type Period } from '@/lib/time';
import { cn } from '@/lib/utils';
import { useZone } from './time';
import { Button } from './ui/button';
import { Field, Input, Select } from './ui/field';

export function FilterBar({ children }: { children: ReactNode }): ReactNode {
  return <div role="group" aria-label="Filters" className="flex flex-wrap items-end gap-x-4 gap-y-3">{children}</div>;
}
export function PeriodFilter<T extends string = Period>({ value, onChange, options = PERIODS as unknown as Record<T, string> }: { value: T; onChange: (value: T) => void; options?: Record<T, string> }): ReactNode {
  return <Field label="Period" className="w-[calc(50%-0.5rem)] sm:w-40"><Select value={value} onChange={(event) => { onChange(event.target.value as T); }}>
    {Object.entries<string>(options).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</Select></Field>;
}
export function HoneypotFilter({ value, onChange, all = true }: { value: string; onChange: (value: string) => void; all?: boolean }): ReactNode {
  const { data } = useHoneypots();
  return <Field label="Honeypot" className="w-[calc(50%-0.5rem)] sm:w-48"><Select value={value} onChange={(event) => { onChange(event.target.value); }}>
    {all && <option value="">All honeypots</option>}{data?.items.map(({ instanceId, name }) => <option key={instanceId} value={instanceId}>{name}</option>)}</Select></Field>;
}
const isAddress = (value: string): boolean => /^(\d{1,3}\.){3}\d{1,3}$/.test(value) ? value.split('.').every((part) => Number(part) < 256) : value.includes(':') && URL.canParse(`http://[${value}]`);
/** Applied when submitted, so a half-typed address is never searched for. */
export function SourceIpFilter({ value, onChange }: { value: string; onChange: (value: string) => void }): ReactNode {
  const [text, setText] = useState(value), [invalid, setInvalid] = useState(false), errorId = useId();
  useEffect(() => { setText(value); setInvalid(false); }, [value]);
  return <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => { event.preventDefault(); const entered = text.trim(), wrong = entered !== '' && !isAddress(entered); setInvalid(wrong); if (!wrong) onChange(entered); }}>
    <Field label="Source IP" className="w-44"><Input value={text} maxLength={45} autoComplete="off" spellCheck={false} aria-invalid={invalid} aria-describedby={invalid ? errorId : undefined} onChange={(event) => { setText(event.target.value); }} /></Field>
    <Button type="submit" variant="outline" aria-label="Apply source IP">Apply</Button>{invalid && <p id={errorId} role="alert" className="w-full text-sm text-danger">Enter a complete IPv4 or IPv6 address.</p>}</form>;
}
export function TestActivityFilter({ value, onChange }: { value: boolean; onChange: (value: boolean) => void }): ReactNode {
  return <label className="flex h-9 items-center gap-2 text-sm text-subtle"><input type="checkbox" className="size-4 accent-primary" checked={value} onChange={(event) => { onChange(event.target.checked); }} />Include test activity</label>;
}
export function TestActivityNotice(): ReactNode {
  return <p role="status" className="flex items-start gap-3 rounded-card border border-warning/60 px-4 py-3 text-sm text-subtle"><FlaskConical className="mt-0.5 size-4 shrink-0 text-warning" aria-hidden />
    <span><strong className="font-semibold text-foreground">Test activity is included.</strong> These numbers and lists also contain this project's own tests, not only visitors.</span></p>;
}
export const TestLabel = (): ReactNode => <span className="inline-block shrink-0 rounded border border-input px-1.5 py-0.5 text-xs text-subtle">Test</span>;
export function Notice({ children }: { children: ReactNode }): ReactNode {
  return <div role="status" className="flex items-start gap-3 rounded-card border border-input px-4 py-3 text-sm text-subtle"><Info className="mt-0.5 size-4 shrink-0 text-info" aria-hidden /><p>{children}</p></div>;
}
/** A choice between a few ways to show the same data. */
export function Choice<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: Record<T, string>; onChange: (value: T) => void }): ReactNode {
  return <div role="group" aria-label={label} className="flex rounded-md border border-input p-0.5 text-sm">{Object.entries<string>(options).map(([key, text]) => <button key={key} type="button" aria-pressed={key === value} onClick={() => { if (key !== value) onChange(key as T); }}
    className={cn('whitespace-nowrap rounded px-3 py-1 font-medium', key === value ? 'bg-accent text-accent-foreground' : 'text-muted-foreground hover:text-foreground')}>{text}</button>)}</div>;
}

/** A period, or a range entered below the other filters. The range is applied when submitted. */
export function useRangeFilter({ search, change }: { search: EventSearch; change: (changes: Partial<EventSearch>) => void }): { period: ReactNode; range: ReactNode } {
  const { zone } = useZone(), [custom, setCustom] = useState(search.period === 'custom');
  useEffect(() => { setCustom(search.period === 'custom'); }, [search.period]);
  return { period: <PeriodFilter value={custom ? 'custom' : search.period} options={{ ...PERIODS, custom: 'Custom range' }} onChange={(period) => { if (period === 'custom') setCustom(true); else { setCustom(false); change({ period, from: undefined, to: undefined }); } }} />,
    range: custom && <CustomRange key={`${zone} ${search.from} ${search.to}`} search={search} onApply={(from, to) => { change({ period: 'custom', from, to }); }} /> };
}
function CustomRange({ search, onApply }: { search: EventSearch; onApply: (from?: string, to?: string) => void }): ReactNode {
  const { zone } = useZone(), current = searchRange(search), [from, setFrom] = useState(toField(current.from, zone)), [to, setTo] = useState(toField(current.to, zone)), [error, setError] = useState<string | null>(null);
  const apply = (): void => {
    const start = fromField(from, zone), end = fromField(to, zone);
    if (!start && !end) { setError('Enter a start or an end.'); return; }
    if (start && end && start >= end) { setError('The start must be before the end.'); return; }
    setError(null); onApply(start, end);
  };
  const zoneName = zone === 'utc' ? 'UTC' : 'local time';
  return <form noValidate className="flex flex-wrap items-end gap-x-4 gap-y-3" onSubmit={(event) => { event.preventDefault(); apply(); }}>
    <Field label={`From (${zoneName})`} className="w-56"><Input type="datetime-local" value={from} max="9999-12-31T23:59" onChange={(event) => { setFrom(event.target.value); }} aria-invalid={error !== null} /></Field>
    <Field label={`To (${zoneName})`} className="w-56"><Input type="datetime-local" value={to} max="9999-12-31T23:59" onChange={(event) => { setTo(event.target.value); }} aria-invalid={error !== null} /></Field>
    <Button type="submit" variant="outline">Apply range</Button>{error && <p role="alert" className="w-full text-sm text-danger">{error}</p>}</form>;
}

const NAMES = { sourceIp: 'source IP', eventType: 'event type', service: 'service' } as const;
export function MissingFilters({ missing }: { missing: Array<keyof typeof NAMES> }): ReactNode {
  return missing.length > 0 && <Notice><strong className="font-semibold text-foreground">Some filters are not applied.</strong> Values from events are kept out of the address, so they do not follow a link into a new tab. Missing: {missing.map((name) => NAMES[name]).join(', ')}.</Notice>;
}
