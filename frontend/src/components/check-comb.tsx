import type { ReactNode } from 'react';
import type { CheckStatus, Report } from '@/api/types';
import { arrangeChecks, CELLS, type CheckCell } from '@/lib/checks';
import { cn } from '@/lib/utils';
import { checkStatus, TONES } from './status';

export const cellsOf = (report: Report | null): CheckCell[] => arrangeChecks(report?.checks ?? []);
/** Such as "14 of 15 passed". */
export const score = (cells: readonly { status: CheckStatus }[]): string =>
  `${cells.filter(({ status }) => status === 'Passed').length} of ${cells.length} passed`;
const summary = (cells: readonly { status: CheckStatus }[]): string =>
  (['Passed', 'Warning', 'Failed', 'Not Assessed'] as const)
    .map(
      (status) => `${cells.filter((cell) => cell.status === status).length} ${checkStatus(status).label.toLowerCase()}`,
    )
    .join(', ');

/** One cell for each check, in five columns. With `onPick` each cell is a button that opens its check; otherwise it is one picture. */
export function CheckComb({
  name,
  cells,
  onPick,
  className,
}: {
  name: string;
  cells: CheckCell[];
  onPick?: (checkId: string) => void;
  className?: string;
}): ReactNode {
  const columns = Math.max(CELLS, cells.length) / 3;
  return (
    <svg
      viewBox={`0 0 ${22 + Math.ceil(columns) * 31.6} 96`}
      className={cn('block h-auto w-full', className)}
      role={onPick ? 'group' : 'img'}
      aria-label={`${name}: ${summary(cells)}`}
    >
      {cells.map(({ area, checkId, title, status }, index) => {
        const { label, tone } = checkStatus(status),
          { fill, stroke, ink, dash, path } = TONES[tone].cell,
          row = index % 3,
          text = `${area}, ${title}: ${label}`;
        return (
          <g
            key={checkId}
            data-tone={tone}
            transform={`translate(${18 + Math.floor(index / 3) * 31.6 + (row % 2) * 15.8} ${19.5 + row * 28})`}
            {...(onPick && {
              role: 'button',
              tabIndex: 0,
              'aria-label': text,
              className: 'group/cell cursor-pointer outline-none',
              onClick: () => {
                onPick(checkId);
              },
              onKeyDown: (event) => {
                if (event.key === 'Enter' || event.key === ' ') {
                  event.preventDefault();
                  onPick(checkId);
                }
              },
            })}
          >
            <title>{text}</title>
            <path
              d="M0 -17 L14.7 -8.5 L14.7 8.5 L0 17 L-14.7 8.5 L-14.7 -8.5 Z"
              fill={fill === 'none' ? 'transparent' : fill}
              stroke={stroke}
              strokeWidth="1.5"
              strokeDasharray={dash}
              className="group-focus-visible/cell:stroke-white group-focus-visible/cell:stroke-[2.5]"
            />
            <path
              d={path}
              transform="translate(-8 -8)"
              fill="none"
              stroke={ink}
              strokeWidth="1.7"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </g>
        );
      })}
    </svg>
  );
}
/** The same cells in one small row, for lists. */
export function CheckStrip({ statuses }: { statuses: CheckStatus[] }): ReactNode {
  return (
    <span className="flex gap-[3px]" role="img" aria-label={summary(statuses.map((status) => ({ status })))}>
      {statuses.map((status, index) => {
        const { fill, stroke, dash } = TONES[checkStatus(status).tone].cell;
        return (
          <svg key={index} aria-hidden width="13" height="15" viewBox="-15 -17.5 30 35">
            <path
              d="M0 -16 L14 -8 L14 8 L0 16 L-14 8 L-14 -8 Z"
              fill={fill}
              stroke={stroke}
              strokeWidth="2.5"
              strokeDasharray={dash && '6 5'}
            />
          </svg>
        );
      })}
    </span>
  );
}
