import type { ReactNode } from 'react';
import { cn } from '@/lib/utils';

/** The state is also written, so it does not depend on colour. */
export function Switch({
  label,
  checked,
  busy = false,
  onChange,
}: {
  label: string;
  checked: boolean;
  busy?: boolean;
  onChange: (checked: boolean) => void;
}): ReactNode {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      aria-disabled={busy}
      onClick={() => {
        if (!busy) onChange(!checked);
      }}
      className={cn('inline-flex min-h-10 shrink-0 items-center gap-2.5 text-sm font-semibold', busy && 'opacity-60')}
    >
      <span
        aria-hidden
        className={cn(
          'relative h-6 w-11 rounded-full border transition-colors motion-reduce:transition-none',
          checked ? 'border-[#5fd3a0] bg-[#1c4639]' : 'border-line-strong bg-page',
        )}
      >
        <span
          className={cn(
            'absolute top-[3px] size-4 rounded-full transition-[left] motion-reduce:transition-none',
            checked ? 'left-[23px] bg-[#8be8bd]' : 'left-[3px] bg-[#8ba4a8]',
          )}
        />
      </span>
      <span aria-hidden className={cn('w-6 text-left', !checked && 'text-text-muted')}>
        {checked ? 'On' : 'Off'}
      </span>
    </button>
  );
}
