import type { UseQueryResult } from '@tanstack/react-query';
import { TriangleAlert } from 'lucide-react';
import type { ReactNode } from 'react';
import { errorMessage } from '@/api/client';
import { Button } from './ui/button';

export function LoadingState({ label = 'Loading' }: { label?: string }): ReactNode {
  return <div role="status" className="space-y-3 py-2"><span className="sr-only">{label}</span>
    {['w-full', 'w-11/12', 'w-4/5'].map((width) => <div key={width} aria-hidden className={`h-5 animate-pulse rounded bg-border/70 ${width}`} />)}</div>;
}
export function EmptyState({ title, children }: { title: string; children?: ReactNode }): ReactNode {
  return <div className="px-4 py-8 text-center"><p className="text-sm font-medium text-subtle">{title}</p>{children && <p className="mx-auto mt-1 max-w-prose text-sm text-muted-foreground">{children}</p>}</div>;
}
export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }): ReactNode {
  return <div role="alert" className="flex flex-wrap items-center gap-3 py-4 text-sm">
    <TriangleAlert className="size-5 shrink-0 text-danger" aria-hidden /><p className="min-w-0 flex-1 basis-60">{errorMessage(error)}</p>
    {onRetry && <Button variant="outline" size="sm" onClick={onRetry}>Try again</Button>}</div>;
}
/** An error replaces the data, so old results are never mistaken for current ones. */
export function QueryView<T>({ query, children }: { query: UseQueryResult<T>; children: (data: T) => ReactNode }): ReactNode {
  if (query.isError) return <ErrorState error={query.error} onRetry={() => { void query.refetch(); }} />;
  return query.data === undefined ? <LoadingState /> : children(query.data);
}
