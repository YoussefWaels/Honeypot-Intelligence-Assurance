import type { ReactNode } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { Overview } from '@/api/types';
import { fillBuckets, formatBucket, MAX_BARS } from '@/lib/time';
import { honeypotColor, Mark, TYPES } from './honeypot';
import { useZone } from './time';

type Part = 'cowrie' | 'opencanary' | 'other';
interface Period extends Record<Part, number> {
  start: string;
  count: number | null;
  gap: number;
}
const PARTS: Part[] = ['cowrie', 'opencanary', 'other'],
  INK = '#a9bfc1',
  GRID = '#284650',
  GAP = 2;
const partName = (part: Part): string => TYPES[part]?.name ?? 'Other';

/** A piece of a stacked bar. Only the highest one is rounded, and the others leave a gap above. */
function Piece({
  part,
  x = 0,
  y = 0,
  width = 0,
  height = 0,
  payload,
}: {
  part: Part;
  x?: number;
  y?: number;
  width?: number;
  height?: number;
  payload?: Period;
}): ReactNode {
  if (!payload?.[part] || height <= 0) return null;
  const top = PARTS.slice(PARTS.indexOf(part) + 1).every((above) => !payload[above]),
    r = top ? Math.min(4, width / 2, height) : 0,
    start = top ? y : y + Math.min(GAP, height - 1);
  return (
    <path
      d={`M${x} ${y + height}V${start + r}q0 ${-r} ${r} ${-r}h${width - 2 * r}q${r} 0 ${r} ${r}V${y + height}Z`}
      fill={honeypotColor(part)}
    />
  );
}
const Stripes = ({ id }: { id: string }): ReactNode => (
  <pattern id={id} width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
    <line x1="0" y1="0" x2="0" y2="7" stroke="#4d6d77" strokeWidth="4" />
  </pattern>
);
export const hasGaps = (activity: Overview['activity'], from: string | null, zone: 'local' | 'utc'): boolean =>
  fillBuckets(activity.points, activity.bucket, from, Date.now(), zone).some(({ count }) => count === null);

export function ActivityChart({
  activity,
  from,
  typeOf,
}: {
  activity: Overview['activity'];
  from: string | null;
  typeOf: (instanceId: string) => string | undefined;
}): ReactNode {
  const { zone } = useZone(),
    unit = activity.bucket,
    filled = fillBuckets(activity.points, unit, from, Date.now(), zone),
    most = Math.max(4, ...filled.map(({ count }) => count ?? 0));
  const data = filled.map(({ start, count, instances = {} }): Period => {
    const parts = { cowrie: 0, opencanary: 0, other: 0 };
    for (const [instance, events] of Object.entries(instances)) {
      const type = typeOf(instance);
      parts[type === 'cowrie' || type === 'opencanary' ? type : 'other'] += events;
    }
    // Short, at the baseline, and never a number.
    return { start, count, ...parts, gap: count === null ? most * 0.08 : 0 };
  });
  const total = data.reduce((sum, { count }) => sum + (count ?? 0), 0),
    used = PARTS.filter((part) => part !== 'other' || data.some(({ other }) => other > 0));
  const shortened =
    data.length === MAX_BARS && activity.points.some(({ start }) => Date.parse(start) < Date.parse(data[0]!.start));
  const amount = (period: Period, part: Part): string =>
    period.count === null ? 'Not available' : period[part].toLocaleString();
  return (
    <figure>
      <div
        className="h-60"
        role="group"
        aria-label={`Bar chart of events per ${unit}, ${total} in total. The table below has the same numbers.`}
      >
        <ResponsiveContainer width="100%" height="100%" initialDimension={{ width: 600, height: 240 }}>
          <BarChart data={data} margin={{ top: 8, right: 4, bottom: 0, left: 0 }} barCategoryGap="20%">
            <CartesianGrid vertical={false} stroke={GRID} />
            <defs>
              <Stripes id="not-available" />
            </defs>
            <XAxis
              dataKey="start"
              tickFormatter={(start: string) => formatBucket(start, unit, zone)}
              tick={{ fill: INK, fontSize: 13 }}
              tickLine={false}
              axisLine={{ stroke: '#3a5a64' }}
              minTickGap={24}
            />
            <YAxis
              allowDecimals={false}
              width={40}
              tick={{ fill: INK, fontSize: 13 }}
              tickLine={false}
              axisLine={false}
              domain={[0, most === 4 ? 4 : 'auto']}
            />
            <Tooltip
              cursor={{ fill: '#1b343c', stroke: 'none' }}
              isAnimationActive={false}
              content={({ active: shown, payload }) => {
                const period = payload?.[0]?.payload as Period | undefined;
                return shown && period ? (
                  <div className="rounded-control border border-line-strong bg-page px-3 py-2 text-sm">
                    <p className="font-semibold">{formatBucket(period.start, unit, zone, true)}</p>
                    {period.count === null ? (
                      <p>Not available</p>
                    ) : (
                      used.map((part) => (
                        <p key={part} className="flex items-center gap-2">
                          <Mark type={part} />
                          {partName(part)}
                          <span className="ml-auto pl-4 tabular-nums">{period[part].toLocaleString()}</span>
                        </p>
                      ))
                    )}
                  </div>
                ) : null;
              }}
            />
            {PARTS.map((part) => (
              <Bar
                key={part}
                dataKey={part}
                stackId="events"
                fill={honeypotColor(part)}
                maxBarSize={24}
                isAnimationActive={false}
                shape={(props: object) => <Piece {...props} part={part} />}
              />
            ))}
            <Bar
              dataKey="gap"
              stackId="events"
              fill="url(#not-available)"
              maxBarSize={24}
              radius={4}
              isAnimationActive={false}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <figcaption className="mt-3 text-xs text-text-muted">
        <p>
          Per {unit}, in {zone === 'utc' ? 'UTC' : 'local time'}.
          {shortened && ` Only the latest ${MAX_BARS} ${unit}s are drawn.`}
          {data.some(({ count }) => count === null) &&
            ' Not available: nothing was received, so it is not known whether collection was working.'}
        </p>
        <details className="mt-2">
          <summary className="w-fit cursor-pointer rounded text-subtle">Show as table</summary>
          <div className="mt-2 max-h-48 overflow-y-auto" tabIndex={0} role="region" aria-label="Events per period">
            <table className="w-full max-w-lg text-left text-sm">
              <thead>
                <tr>
                  <th scope="col" className="py-1 font-medium">
                    {unit === 'day' ? 'Day' : 'Hour'}
                  </th>
                  {used.map((part) => (
                    <th key={part} scope="col" className="py-1 text-right font-medium">
                      {partName(part)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {data.map((period) => (
                  <tr key={period.start} className="text-subtle">
                    <td className="border-t py-1">{formatBucket(period.start, unit, zone, true)}</td>
                    {used.map((part) => (
                      <td key={part} className="border-t py-1 text-right tabular-nums">
                        {amount(period, part)}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      </figcaption>
    </figure>
  );
}

/** The last seven days as one line. It is broken where nothing was received. */
export function Trend({ values }: { values: Array<number | null> }): ReactNode {
  const most = Math.max(1, ...values.map((value) => value ?? 0)),
    points = values.map((value, index) =>
      value === null ? null : ([(index * 100) / Math.max(1, values.length - 1), 32 - (30 * value) / most] as const),
    ),
    runs: Array<Array<readonly [number, number]>> = [[]];
  for (const point of points)
    if (point) runs.at(-1)!.push(point);
    else if (runs.at(-1)!.length) runs.push([]);
  const line = (run: Array<readonly [number, number]>): string =>
    run.map(([x, y]) => `${x.toFixed(1)} ${y.toFixed(1)}`).join('L');
  return (
    <svg
      aria-hidden
      viewBox="0 0 100 34"
      preserveAspectRatio="none"
      className="h-[34px] w-[88px] shrink-0 overflow-visible"
    >
      {runs
        .filter((run) => run.length)
        .map((run) => (
          <g key={run[0]![0]}>
            <path
              d={`M${run[0]![0].toFixed(1)} 34L${line(run)}L${run.at(-1)![0].toFixed(1)} 34Z`}
              fill="#e8ad35"
              fillOpacity="0.12"
            />
            <path
              d={`M${line(run)}${run.length === 1 ? 'h.01' : ''}`}
              fill="none"
              stroke="#e8ad35"
              strokeWidth="2"
              strokeLinejoin="round"
              strokeLinecap="round"
              vectorEffect="non-scaling-stroke"
            />
          </g>
        ))}
    </svg>
  );
}
