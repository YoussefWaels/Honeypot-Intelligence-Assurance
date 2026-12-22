import type { ReactNode } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { Overview } from '@/api/types';
import { fillBuckets, formatBucket, MAX_BARS } from '@/lib/time';
import { useZone } from './time';

const INK = '#9ca3af', GRID = '#374151';
export function ActivityChart({ activity, from }: { activity: Overview['activity']; from: string | null }): ReactNode {
  const { zone } = useZone(), unit = activity.bucket, data = fillBuckets(activity.points, unit, from), active = data.filter(({ count }) => count > 0);
  const total = data.reduce((sum, { count }) => sum + count, 0);
  const shortened = data.length === MAX_BARS && activity.points.some(({ start }) => Date.parse(start) < Date.parse(data[0]!.start));
  return <figure>
    <div className="h-60" role="group" aria-label={`Bar chart of events per ${unit}, ${total} in total. The table below has the same numbers.`}>
      <ResponsiveContainer width="100%" height="100%" initialDimension={{ width: 600, height: 240 }}>
        <BarChart data={data} margin={{ top: 8, right: 4, bottom: 0, left: 0 }} barCategoryGap="20%">
          <CartesianGrid vertical={false} stroke={GRID} />
          <XAxis dataKey="start" tickFormatter={(start: string) => formatBucket(start, unit, zone)} tick={{ fill: INK, fontSize: 12 }} tickLine={false} axisLine={{ stroke: GRID }} minTickGap={24} />
          <YAxis allowDecimals={false} width={40} tick={{ fill: INK, fontSize: 12 }} tickLine={false} axisLine={false} />
          <Tooltip cursor={{ fill: GRID, fillOpacity: 0.45, stroke: 'none' }} isAnimationActive={false} content={({ active: shown, payload }) => {
            const point = payload?.[0]?.payload as { start: string; count: number } | undefined;
            return shown && point ? <div className="rounded-md border bg-background px-3 py-2 text-sm"><p className="font-semibold">{point.count.toLocaleString()} {point.count === 1 ? 'event' : 'events'}</p><p className="text-xs text-subtle">{formatBucket(point.start, unit, zone, true)}</p></div> : null;
          }} />
          <Bar dataKey="count" fill="#60a5fa" maxBarSize={24} radius={[4, 4, 0, 0]} isAnimationActive={false} />
        </BarChart>
      </ResponsiveContainer>
    </div>
    <figcaption className="mt-3 text-xs text-muted-foreground">
      <p>Events per {unit === 'day' ? 'UTC day' : 'hour'}.{shortened && ` Only the latest ${MAX_BARS} ${unit}s are drawn.`}</p>
      <details className="mt-2"><summary className="w-fit cursor-pointer rounded text-subtle">Show as table</summary>
        <div className="mt-2 max-h-48 overflow-y-auto" tabIndex={0} role="region" aria-label="Events per period"><table className="w-full max-w-sm text-left text-sm"><thead><tr><th scope="col" className="py-1 font-medium">{unit === 'day' ? 'Day' : 'Hour'}</th><th scope="col" className="py-1 text-right font-medium">Events</th></tr></thead>
          <tbody>{active.map(({ start, count }) => <tr key={start} className="border-t text-subtle"><td className="py-1">{formatBucket(start, unit, zone, true)}</td><td className="py-1 text-right tabular-nums">{count.toLocaleString()}</td></tr>)}</tbody></table>
          <p className="mt-2">Periods without events are not listed.</p></div></details>
    </figcaption>
  </figure>;
}
