import { useState, type ReactNode } from 'react';
import { useHoneypots } from '@/api/queries';
import { PERIODS, type Period } from '@/lib/time';
import { Button } from './ui/button';
import { Field, Input, Select } from './ui/field';

export function FilterBar({ children }: { children: ReactNode }): ReactNode {
  return <div role="group" aria-label="Filters" className="flex flex-wrap items-end gap-x-4 gap-y-3">{children}</div>;
}
export function PeriodFilter({ value, onChange }: { value: Period; onChange: (value: Period) => void }): ReactNode {
  return <Field label="Period" className="w-40"><Select value={value} onChange={(event) => { onChange(event.target.value as Period); }}>
    {Object.entries(PERIODS).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</Select></Field>;
}
export function HoneypotFilter({ value, onChange, all = true }: { value: string; onChange: (value: string) => void; all?: boolean }): ReactNode {
  const { data } = useHoneypots();
  return <Field label="Honeypot" className="w-48"><Select value={value} onChange={(event) => { onChange(event.target.value); }}>
    {all && <option value="">All honeypots</option>}{data?.items.map(({ instanceId, name }) => <option key={instanceId} value={instanceId}>{name}</option>)}</Select></Field>;
}
/** Applied when submitted, so a half-typed address is never searched for. */
export function SourceIpFilter({ value, onChange }: { value: string; onChange: (value: string) => void }): ReactNode {
  const [text, setText] = useState(value);
  return <form className="flex items-end gap-2" onSubmit={(event) => { event.preventDefault(); onChange(text.trim()); }}>
    <Field label="Source IP" className="w-44"><Input value={text} maxLength={45} autoComplete="off" spellCheck={false} onChange={(event) => { setText(event.target.value); if (!event.target.value) onChange(''); }} /></Field>
    <Button type="submit" variant="outline">Apply</Button></form>;
}
export function TestActivityFilter({ value, onChange }: { value: boolean; onChange: (value: boolean) => void }): ReactNode {
  return <label className="flex h-9 items-center gap-2 text-sm text-subtle"><input type="checkbox" className="size-4 accent-primary" checked={value} onChange={(event) => { onChange(event.target.checked); }} />Include test activity</label>;
}
