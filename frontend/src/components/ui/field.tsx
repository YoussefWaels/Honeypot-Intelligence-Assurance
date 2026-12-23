import type { ComponentProps, ReactNode } from 'react';
import { cn } from '@/lib/utils';

const control =
  'h-[42px] w-full min-w-0 rounded-control border border-line-strong bg-page px-[11px] text-base text-text placeholder:text-[#8ba4a8] disabled:opacity-50 aria-invalid:border-failed';
export function Input({ className, ...props }: ComponentProps<'input'>): ReactNode {
  return <input className={cn(control, className)} {...props} />;
}
/** A native list works with every keyboard and screen reader, and needs no injected styles. */
export function Select({ className, ...props }: ComponentProps<'select'>): ReactNode {
  return <select className={cn(control, 'pr-2', className)} {...props} />;
}
export function Field({
  label,
  children,
  className,
}: {
  label: string;
  children: ReactNode;
  className?: string;
}): ReactNode {
  return (
    <label className={cn('flex min-w-0 flex-col gap-[5px] text-sm text-text-muted', className)}>
      <span>{label}</span>
      {children}
    </label>
  );
}
