import type { ReactNode } from 'react';

/** An empty cell that is filling with honey. */
export function Logo({ color = '#e8ad35' }: { color?: string }): ReactNode {
  return (
    <svg aria-hidden width="34" height="38" viewBox="-17 -19 34 38" className="shrink-0">
      <path
        d="M0 -17 L14.7 -8.5 L14.7 8.5 L0 17 L-14.7 8.5 L-14.7 -8.5 Z"
        fill="none"
        stroke={color}
        strokeWidth="2.4"
        strokeLinejoin="round"
      />
      <path d="M-9.5 0.5 Q-4.7 -2.5 0 0.5 T9.5 0.5 V5.5 L0 11 L-9.5 5.5 Z" fill={color} />
    </svg>
  );
}
