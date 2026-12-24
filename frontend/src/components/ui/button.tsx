import { cva, type VariantProps } from 'class-variance-authority';
import type { ComponentProps, ReactNode } from 'react';
import { cn } from '@/lib/utils';

export const buttonVariants = cva(
  'inline-flex shrink-0 items-center justify-center gap-2 whitespace-nowrap rounded-control font-[550] transition-colors disabled:cursor-not-allowed disabled:opacity-50 aria-disabled:cursor-not-allowed aria-disabled:opacity-50 [&_svg]:size-4.5 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        default: 'border border-text bg-text text-ink hover:bg-white',
        outline: 'border border-line-strong text-text hover:bg-selected',
        ghost: 'text-subtle hover:bg-selected hover:text-text',
      },
      size: { default: 'h-10 px-[15px]', lg: 'h-11 px-[15px]', icon: 'size-10' },
    },
    defaultVariants: { variant: 'default', size: 'default' },
  },
);
export function Button({
  className,
  variant,
  size,
  type = 'button',
  ...props
}: ComponentProps<'button'> & VariantProps<typeof buttonVariants>): ReactNode {
  return (
    <button
      type={type}
      className={cn(
        buttonVariants({ variant, size: size ?? (variant === undefined || variant === 'default' ? 'lg' : 'default') }),
        className,
      )}
      {...props}
    />
  );
}
