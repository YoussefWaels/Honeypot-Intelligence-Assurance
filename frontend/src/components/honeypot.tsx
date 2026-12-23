import type { ReactNode } from 'react';
import { useHoneypotName } from '@/api/queries';
import type { Honeypot } from '@/api/types';
import { cn } from '@/lib/utils';

export const TYPES: Readonly<Record<string, { name: string }>> = {
  cowrie: { name: 'Cowrie' },
  opencanary: { name: 'OpenCanary' },
};
/** An OpenCanary honeypot offers a website, a file server or both. */
export function honeypotRole({
  honeypotType,
  expectedServices,
}: Pick<Honeypot, 'honeypotType' | 'expectedServices'>): string {
  if (honeypotType !== 'opencanary') return honeypotType === 'cowrie' ? 'Pretends to be a Linux server' : honeypotType;
  const offers = (service: string): boolean => expectedServices.some(({ name }) => name.toLowerCase() === service);
  return offers('http') && !offers('ftp')
    ? 'Pretends to be a website with a login page'
    : offers('ftp') && !offers('http')
      ? 'Pretends to be a file server'
      : 'Pretends to be a web and file server';
}
/** Blue is Cowrie and pink is OpenCanary on every page, whatever the filter. */
export const honeypotColor = (type: string | undefined): string =>
  type === 'cowrie' ? '#3f97e0' : type === 'opencanary' ? '#d9629b' : '#a9bfc1';
export function Mark({ type, className }: { type: string | undefined; className?: string }): ReactNode {
  return (
    <span
      aria-hidden
      className={cn('size-[9px] shrink-0 rounded-[3px]', className)}
      style={{ background: honeypotColor(type) }}
    />
  );
}
export function HoneypotName({
  instanceId,
  type,
  className,
}: {
  instanceId: string;
  type: string | undefined;
  className?: string;
}): ReactNode {
  const name = useHoneypotName();
  return (
    <span className={cn('inline-flex min-w-0 items-center gap-2', className)}>
      <Mark type={type} />
      {name(instanceId)}
    </span>
  );
}
