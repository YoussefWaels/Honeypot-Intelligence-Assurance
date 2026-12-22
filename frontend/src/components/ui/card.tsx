import type { ComponentProps, ReactNode } from 'react';
import { cn } from '@/lib/utils';

export function Card({ className, ...props }: ComponentProps<'section'>): ReactNode {
  return <section className={cn('min-w-0 rounded-card border bg-card p-5', className)} {...props} />;
}
export function CardTitle({ className, ...props }: ComponentProps<'h2'>): ReactNode {
  return <h2 className={cn('text-base font-semibold', className)} {...props} />;
}
