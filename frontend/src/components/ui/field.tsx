import type { ComponentProps, ReactNode } from 'react';
import { cn } from '@/lib/utils';

const control = 'h-9 w-full rounded-md border border-input bg-background px-3 text-sm text-foreground placeholder:text-muted-foreground disabled:opacity-50 aria-invalid:border-danger';
export function Input({ className, ...props }: ComponentProps<'input'>): ReactNode { return <input className={cn(control, className)} {...props} />; }
/** A native list works with every keyboard and screen reader, and needs no injected styles. */
export function Select({ className, ...props }: ComponentProps<'select'>): ReactNode { return <select className={cn(control, 'pr-2', className)} {...props} />; }
export function Field({ label, children, className }: { label: string; children: ReactNode; className?: string }): ReactNode {
  return <label className={cn('flex flex-col gap-1.5 text-sm text-subtle', className)}><span>{label}</span>{children}</label>;
}
