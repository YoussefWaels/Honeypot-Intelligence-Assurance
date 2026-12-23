import type { UseQueryResult } from '@tanstack/react-query';
import { TriangleAlert } from 'lucide-react';
import type { ReactNode } from 'react';
import { errorMessage } from '@/api/client';
import { cn } from '@/lib/utils';
import { Button } from './ui/button';

/** A plain block that keeps the size of what is being loaded. */
export function LoadingState({
  label = 'Loading',
  className = 'h-24',
}: {
  label?: string;
  className?: string;
}): ReactNode {
  return (
    <div role="status" className={cn('w-full rounded-control bg-selected', className)}>
      <span className="sr-only">{label}</span>
    </div>
  );
}
export function EmptyState({ title, children }: { title: string; children?: ReactNode }): ReactNode {
  return (
    <div className="flex items-center gap-[18px] px-1 py-2">
      <svg
        aria-hidden
        width="58"
        height="52"
        viewBox="0 0 58 52"
        fill="none"
        stroke="#4d6d77"
        strokeWidth="1.5"
        strokeDasharray="3 3"
        className="shrink-0"
      >
        <path d="M15 2l12 7v14l-12 7-12-7V9zM43 2l12 7v14l-12 7-12-7V9zM29 24l12 7v14l-12 7-12-7V31z" />
      </svg>
      <div>
        <p className="font-semibold">{title}</p>
        {children && <p className="mt-1 max-w-[60ch] text-text-muted">{children}</p>}
      </div>
    </div>
  );
}
export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }): ReactNode {
  return (
    <div role="alert" className="flex flex-wrap items-center gap-3 py-2">
      <TriangleAlert className="size-5 shrink-0 text-failed" strokeWidth={1.8} aria-hidden />
      <p className="min-w-0 flex-1 basis-60">{errorMessage(error)}</p>
      {onRetry && (
        <Button variant="outline" onClick={onRetry}>
          Try again
        </Button>
      )}
    </div>
  );
}
/** An error replaces the data, so old results are never mistaken for current ones. */
export function QueryView<T>({
  query,
  loading,
  children,
}: {
  query: UseQueryResult<T>;
  loading?: string;
  children: (data: T) => ReactNode;
}): ReactNode {
  if (query.isError)
    return (
      <ErrorState
        error={query.error}
        onRetry={() => {
          void query.refetch();
        }}
      />
    );
  return query.data === undefined ? <LoadingState className={loading} /> : children(query.data);
}
