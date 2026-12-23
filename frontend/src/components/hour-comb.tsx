import { useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { dayStart, formatDay, formatWeekday, hourOf, type Zone } from '@/lib/time';
import { useZone } from './time';

const DAYS = 7,
  HOURS = 24;
/** Fixed limits, so that a quiet week looks quiet. */
const LEVELS = [
  { from: 51, name: 'Over 50', fill: '#ffdc85' },
  { from: 26, name: '26 to 50', fill: '#e8ad35' },
  { from: 11, name: '11 to 25', fill: '#b38422' },
  { from: 4, name: '4 to 10', fill: '#80641f' },
  { from: 1, name: '1 to 3', fill: '#4d411f' },
];
const EMPTY = { name: 'None recorded', fill: '#11242a', stroke: '#27454f' };
export const level = (count: number): { name: string; fill: string; stroke: string } => {
  const found = LEVELS.find(({ from }) => count >= from);
  return found ? { ...found, stroke: found.fill } : EMPTY;
};

export interface HourCell {
  row: number;
  hour: number;
  day: string;
  count: number;
}
/** One cell for each hour of the last seven days that has begun, in the chosen time zone. */
export function arrangeHours(
  hours: ReadonlyArray<{ start: string; count: number }>,
  zone: Zone,
  now = Date.now(),
): HourCell[] {
  const days = Array.from({ length: DAYS }, (_, row) => dayStart(DAYS - 1 - row, zone, now).toISOString()),
    counts = new Map<string, number>();
  for (const { start, count } of hours) {
    const at = Date.parse(start),
      key = `${dayStart(0, zone, at).toISOString()} ${hourOf(at, zone)}`;
    counts.set(key, (counts.get(key) ?? 0) + count);
  }
  return days
    .flatMap((day, row) =>
      Array.from({ length: HOURS }, (_, hour) => ({ row, hour, day, count: counts.get(`${day} ${hour}`) ?? 0 })),
    )
    .filter(({ row, hour }) => row < DAYS - 1 || hour <= hourOf(now, zone));
}
const two = (hour: number): string => `${String(hour % HOURS).padStart(2, '0')}:00`;
const amount = (count: number): string =>
  count ? `${count.toLocaleString()} ${count === 1 ? 'event' : 'events'}` : 'none recorded';
export const cellName = ({ day, hour, count }: HourCell, zone: Zone): string =>
  `${formatDay(day, zone, false)}, ${two(hour)} to ${two(hour + 1)}, ${amount(count)}`;

const HEXAGON = 'M0 -16.2 L14 -8.1 L14 8.1 L0 16.2 L-14 8.1 L-14 -8.1 Z';
export function HourComb({
  hours,
  title,
  now,
}: {
  hours: ReadonlyArray<{ start: string; count: number }>;
  title: ReactNode;
  now?: number;
}): ReactNode {
  const { zone } = useZone(),
    cells = useMemo(() => arrangeHours(hours, zone, now), [hours, zone, now]),
    grid = useRef<SVGSVGElement>(null);
  const [shown, setShown] = useState<string | null>(null),
    [stop, setStop] = useState<string | null>(null),
    key = ({ row, hour }: Pick<HourCell, 'row' | 'hour'>): string => `${row} ${hour}`;
  const find = (name: string | null): HourCell | undefined => cells.find((cell) => key(cell) === name),
    last = cells.at(-1)!,
    focusable = find(stop) ?? last,
    active = find(shown);
  const busiest = cells.reduce((best, cell) => (cell.count > best.count ? cell : best), last);
  const move = (event: KeyboardEvent, { row, hour }: HourCell): void => {
    const step = {
      ArrowLeft: [0, -1],
      ArrowRight: [0, 1],
      ArrowUp: [-1, 0],
      ArrowDown: [1, 0],
      Home: [0, -hour],
      End: [0, HOURS - 1 - hour],
    }[event.key];
    if (!step) return;
    event.preventDefault();
    const target = Math.min(DAYS - 1, Math.max(0, row + step[0]!)),
      next = cells.filter((cell) => cell.row === target).findLast((cell) => cell.hour <= Math.max(0, hour + step[1]!));
    if (next) {
      setStop(key(next));
      grid.current?.querySelector<SVGPathElement>(`[data-cell="${key(next)}"]`)?.focus();
    }
  };
  return (
    <div>
      <div className="flex flex-wrap items-baseline justify-between gap-x-5 gap-y-2">
        {title}
        <p className="text-text-muted" data-testid="comb-line">
          {active
            ? cellName(active, zone)
            : busiest.count
              ? `Busiest hour: ${cellName(busiest, zone)}`
              : 'No activity yet'}
        </p>
      </div>
      <div className="relative mt-3.5 overflow-x-auto">
        <svg
          ref={grid}
          viewBox="0 0 800 214"
          className="block h-auto w-full min-w-[580px]"
          role="grid"
          aria-label="Events per hour for 7 days. Use the arrow keys to move between hours."
          onMouseLeave={() => {
            setShown(null);
          }}
        >
          {Array.from({ length: DAYS }, (_, row) => {
            const own = cells.filter((cell) => cell.row === row);
            return (
              <g key={row} role="row">
                <text role="rowheader" x="0" y={22.5 + row * 27} fill="#a9bfc1" fontSize="13">
                  {row === DAYS - 1 ? 'Today' : formatWeekday(own[0]!.day, zone)}
                </text>
                {own.map((cell) => {
                  const { fill, stroke } = level(cell.count),
                    name = key(cell),
                    on = shown === name;
                  return (
                    <path
                      key={name}
                      data-cell={name}
                      role="gridcell"
                      tabIndex={cell === focusable ? 0 : -1}
                      aria-label={cellName(cell, zone)}
                      className="outline-none"
                      d={HEXAGON}
                      transform={`translate(${78 + cell.hour * 29.4 + (row % 2) * 14.7} ${18 + row * 27})`}
                      fill={fill}
                      stroke={on ? '#ffffff' : stroke}
                      strokeWidth={on ? 2.5 : 1}
                      onMouseEnter={() => {
                        setShown(name);
                      }}
                      onClick={() => {
                        setShown(name);
                      }}
                      onFocus={() => {
                        setShown(name);
                        setStop(name);
                      }}
                      onBlur={() => {
                        setShown(null);
                      }}
                      onKeyDown={(event) => {
                        move(event, cell);
                      }}
                    />
                  );
                })}
              </g>
            );
          })}
          <g aria-hidden>
            {[0, 6, 12, 18, 23].map((hour) => (
              <text key={hour} x={85 + hour * 29.4} y="211" fill="#a9bfc1" fontSize="13" textAnchor="middle">
                {two(hour)}
              </text>
            ))}
          </g>
        </svg>
      </div>
      <div aria-hidden className="mt-3 flex flex-wrap gap-x-4 gap-y-1.5 text-xs text-text-muted">
        <span>Events per hour</span>
        {[{ ...EMPTY, stroke: '#4d6d77' }, ...LEVELS.toReversed()].map(({ name, fill, ...rest }) => (
          <span key={name} className="inline-flex items-center gap-[7px]">
            <svg width="14" height="16" viewBox="-15 -17 30 34">
              <path
                d="M0 -16 L14 -8 L14 8 L0 16 L-14 8 L-14 -8 Z"
                fill={fill}
                stroke={'stroke' in rest ? rest.stroke : fill}
                strokeWidth="2"
              />
            </svg>
            {name}
          </span>
        ))}
      </div>
      <div className="relative">
        <div className="sr-only">
          <table>
            <caption>Events per hour</caption>
            <thead>
              <tr>
                <th scope="col">Day</th>
                {Array.from({ length: HOURS }, (_, hour) => (
                  <th key={hour} scope="col">
                    {two(hour)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {Array.from({ length: DAYS }, (_, row) => {
                const own = cells.filter((cell) => cell.row === row);
                return (
                  <tr key={row}>
                    <th scope="row">{formatDay(own[0]!.day, zone, false)}</th>
                    {own.map(({ hour, count }) => (
                      <td key={hour}>{count || 'None recorded'}</td>
                    ))}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
