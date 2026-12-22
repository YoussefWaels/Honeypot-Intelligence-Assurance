import { useQueryClient, useIsFetching } from '@tanstack/react-query';
import { RefreshCw } from 'lucide-react';
import { useEffect, useRef, type ReactNode } from 'react';
import { cn } from '@/lib/utils';
import { Button } from './ui/button';
import { Link, type LinkProps } from 'react-router';
import { Card } from './ui/card';

/** A page's title and refresh button. New pages receive the focus, so keyboard and screen reader users start at the top. */
export function PageHeader({ title, subtitle, children }: { title: string; subtitle?: ReactNode; children?: ReactNode }): ReactNode {
  const heading = useRef<HTMLHeadingElement>(null), queries = useQueryClient(), busy = useIsFetching() > 0;
  useEffect(() => { document.title = `${title} - HIA Workbench`; }, [title]);
  useEffect(() => { heading.current?.focus({ preventScroll: true }); window.scrollTo?.(0, 0); }, []);
  return <header className="space-y-5">
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0"><h1 ref={heading} tabIndex={-1} className="text-2xl font-bold outline-none [overflow-wrap:anywhere]">{title}</h1>{subtitle && <div className="mt-1 text-sm text-muted-foreground">{subtitle}</div>}</div>
      <Button variant="outline" size="sm" aria-disabled={busy} onClick={() => { if (!busy) void queries.invalidateQueries(); }}><RefreshCw aria-hidden className={cn(busy && 'animate-spin')} />Refresh</Button>
    </div>{children}</header>;
}
/** The whole card is the link. */
export function NumberCard({ label, value, tone, note, link }: { label: string; value: string; tone: 'info' | 'warning' | 'success' | 'plain'; note?: ReactNode; link: LinkProps }): ReactNode {
  return <Card className="relative hover:border-input"><h2 className="text-sm text-muted-foreground"><Link {...link} className="rounded after:absolute after:inset-0 after:rounded-card">{label}</Link></h2>
    <p className={cn('mt-2 text-3xl font-bold', { info: 'text-info', warning: 'text-warning', success: 'text-success', plain: 'text-subtle' }[tone])}>{value}</p>
    {note && <p className="mt-1 text-xs text-muted-foreground">{note}</p>}</Card>;
}
export function Facts({ items }: { items: Array<[string, ReactNode]> }): ReactNode {
  return <dl className="divide-y text-sm">{items.map(([name, value]) => <div key={name} className="grid gap-x-4 gap-y-0.5 py-2.5 sm:grid-cols-[10rem_minmax(0,1fr)]"><dt className="text-muted-foreground">{name}</dt><dd className="min-w-0 [overflow-wrap:anywhere]">{value}</dd></div>)}</dl>;
}
