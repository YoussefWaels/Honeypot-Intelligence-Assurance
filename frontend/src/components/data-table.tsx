import { ChevronLeft, ChevronRight } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { cn } from '@/lib/utils';
import { Button } from './ui/button';

export interface Column<T> {
  header: string;
  cell: (row: T, index: number) => ReactNode;
  className?: string;
  hideHeader?: boolean;
}
/** Fills its panel from edge to edge. */
export function DataTable<T>({
  label,
  columns,
  rows,
  rowKey,
  selected,
  compact,
}: {
  /** Less space between the columns, for a table beside a panel. */ compact?: boolean;
  label: string;
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  selected?: string | null;
}): ReactNode {
  return (
    // Focusable, so a wide table can be scrolled with the keyboard.
    <div className="relative overflow-x-auto" role="region" aria-label={label} tabIndex={0}>
      <table className="w-full border-separate border-spacing-0 text-left tabular-nums">
        <thead>
          <tr>
            {columns.map(({ header, className, hideHeader }) => (
              <th
                key={header}
                scope="col"
                className={cn(
                  'whitespace-nowrap bg-panel-sunken py-3',
                  compact ? 'px-2.5 first:pl-5 last:pr-5' : 'px-5',
                  ' text-sm font-medium text-text-muted',
                  className,
                )}
              >
                {hideHeader ? <span className="sr-only">{header}</span> : header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={rowKey(row)} className={rowKey(row) === selected ? 'bg-selected' : 'hover:bg-panel-hover'}>
              {columns.map(({ header, cell, className }) => (
                <td
                  key={header}
                  className={cn(
                    'border-t py-[9px] align-middle',
                    compact ? 'px-2.5 first:pl-5 last:pr-5' : 'px-5',
                    className,
                  )}
                >
                  {cell(row, index)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** The API gives only the next position, so earlier ones are remembered here. A changed `key` starts again. */
export function useCursor(key: string): {
  cursor: string | undefined;
  page: number;
  next: (cursor: string) => void;
  previous: () => void;
} {
  const [state, setState] = useState<{ key: string; cursors: string[] }>({ key, cursors: [] });
  const cursors = state.key === key ? state.cursors : [];
  return {
    cursor: cursors.at(-1),
    page: cursors.length + 1,
    next: (cursor) => {
      setState({ key, cursors: [...cursors, cursor] });
    },
    previous: () => {
      setState({ key, cursors: cursors.slice(0, -1) });
    },
  };
}
export function Pagination({
  pages,
  nextCursor,
  busy,
}: {
  pages: ReturnType<typeof useCursor>;
  nextCursor: string | null;
  busy?: boolean;
}): ReactNode {
  if (pages.page === 1 && !nextCursor) return null;
  return (
    <nav aria-label="Pages" className="flex items-center justify-end gap-3 border-t px-5 py-3.5">
      <span className="mr-auto text-text-muted" aria-live="polite">
        Page {pages.page}
      </span>
      <Button variant="outline" disabled={busy || pages.page === 1} onClick={pages.previous}>
        <ChevronLeft aria-hidden />
        Previous
      </Button>
      <Button
        variant="outline"
        disabled={busy || !nextCursor}
        onClick={() => {
          if (nextCursor) pages.next(nextCursor);
        }}
      >
        Next
        <ChevronRight aria-hidden />
      </Button>
    </nav>
  );
}
