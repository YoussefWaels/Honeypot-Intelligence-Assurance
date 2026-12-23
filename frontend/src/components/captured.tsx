import type { ReactNode } from 'react';
import { cn } from '@/lib/utils';

/** Control, invisible and text-direction characters could hide or reorder what an attacker sent, so they are written out. */
const HIDDEN =
  /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]|[\u{e0000}-\u{e007f}]/gu;
export const visibleText = (value: string): string =>
  value.replace(HIDDEN, (character) => `\\u{${character.codePointAt(0)!.toString(16)}}`);

/** The only way to show text that came from an attacker: always plain text, never markup or a link. */
export function Captured({
  value,
  truncate,
  className,
}: {
  value: string | null;
  truncate?: boolean;
  className?: string;
}): ReactNode {
  if (value === null || value === '') return <None />;
  const text = visibleText(value);
  return (
    <bdi
      dir="ltr"
      className={cn(truncate ? 'block max-w-full truncate' : 'whitespace-pre-wrap [overflow-wrap:anywhere]', className)}
      title={truncate ? text : undefined}
    >
      {text}
    </bdi>
  );
}
export function None({ children = 'Not available' }: { children?: ReactNode }): ReactNode {
  return <span className="text-text-muted">{children}</span>;
}
