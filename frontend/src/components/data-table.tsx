import { ChevronLeft, ChevronRight } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { cn } from '@/lib/utils';
import { Button } from './ui/button';

export interface Column<T> { header: string; cell: (row: T) => ReactNode; className?: string }
export function DataTable<T>({ label, columns, rows, rowKey }: { label: string; columns: Column<T>[]; rows: T[]; rowKey: (row: T) => string }): ReactNode {
  return (
    // Focusable, so a wide table can be scrolled with the keyboard.
    <div className="relative overflow-x-auto" role="region" aria-label={label} tabIndex={0}>
      <table className="w-full text-left text-sm">
        <thead><tr className="border-b">{columns.map(({ header, className }) => <th key={header} scope="col" className={cn('whitespace-nowrap px-3 py-2.5 font-medium text-muted-foreground', className)}>{header}</th>)}</tr></thead>
        <tbody>{rows.map((row) => <tr key={rowKey(row)} className="border-b last:border-0 hover:bg-border/25">
          {columns.map(({ header, cell, className }) => <td key={header} className={cn('px-3 py-2.5 align-middle', className)}>{cell(row)}</td>)}</tr>)}</tbody>
      </table>
    </div>
  );
}

/** The API gives only the next position, so earlier ones are remembered here. A changed `key` starts again. */
export function useCursor(key: string): { cursor: string | undefined; page: number; next: (cursor: string) => void; previous: () => void } {
  const [state, setState] = useState<{ key: string; cursors: string[] }>({ key, cursors: [] });
  const cursors = state.key === key ? state.cursors : [];
  return { cursor: cursors.at(-1), page: cursors.length + 1, next: (cursor) => { setState({ key, cursors: [...cursors, cursor] }); }, previous: () => { setState({ key, cursors: cursors.slice(0, -1) }); } };
}
export function Pagination({ pages, nextCursor, busy }: { pages: ReturnType<typeof useCursor>; nextCursor: string | null; busy?: boolean }): ReactNode {
  if (pages.page === 1 && !nextCursor) return null;
  return <nav aria-label="Pages" className="mt-4 flex items-center justify-end gap-3 text-sm">
    <span className="text-muted-foreground" aria-live="polite">Page {pages.page}</span>
    <Button variant="outline" size="sm" disabled={busy || pages.page === 1} onClick={pages.previous}><ChevronLeft aria-hidden />Previous</Button>
    <Button variant="outline" size="sm" disabled={busy || !nextCursor} onClick={() => { if (nextCursor) pages.next(nextCursor); }}>Next<ChevronRight aria-hidden /></Button></nav>;
}
