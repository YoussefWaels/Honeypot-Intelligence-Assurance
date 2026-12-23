import type { ComponentProps, ReactNode } from 'react';
import { cn } from '@/lib/utils';

export function Card({ className, ...props }: ComponentProps<'section'>): ReactNode {
  return <section className={cn('min-w-0 rounded-card border bg-panel p-5', className)} {...props} />;
}
export function CardTitle({ className, ...props }: ComponentProps<'h2'>): ReactNode {
  return <h2 className={cn('text-[17px] leading-[1.3] font-semibold', className)} {...props} />;
}
/** A honeypot, rule or count that names its panel. */
export function DisplayTitle({ className, ...props }: ComponentProps<'h2'>): ReactNode {
  return (
    <h2
      className={cn('font-display text-[22px] leading-tight font-[650] [overflow-wrap:anywhere]', className)}
      {...props}
    />
  );
}
