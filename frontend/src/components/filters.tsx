import { FlaskConical } from 'lucide-react';
import { useEffect, useId, useState, type ReactNode } from 'react';
import { useHoneypots } from '@/api/queries';
import { PERIODS, type Period } from '@/lib/time';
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
