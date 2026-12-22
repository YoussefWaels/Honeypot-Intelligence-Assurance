import { createContext, use, useState, type ReactNode } from 'react';
import { formatTime, type Zone } from '@/lib/time';

const ZoneContext = createContext<{ zone: Zone; setZone: (zone: Zone) => void }>({ zone: 'local', setZone: () => {} });
export const useZone = () => use(ZoneContext);
/** Kept in memory only: a reload returns to local time. */
export function ZoneProvider({ children }: { children: ReactNode }): ReactNode {
  const [zone, setZone] = useState<Zone>('local');
  return <ZoneContext value={{ zone, setZone }}>{children}</ZoneContext>;
}
/** Local time or UTC, as chosen in the top bar. The other one is in the tooltip, or beside it with `both`. */
export function Time({ value, both }: { value: string | null; both?: boolean }): ReactNode {
  const { zone } = useZone();
  if (!value) return <span className="text-muted-foreground">Not available</span>;
  const local = formatTime(value, 'local'), utc = formatTime(value, 'utc');
  if (both) return <time dateTime={value}>{local} <span className="text-muted-foreground">({utc})</span></time>;
  return <time dateTime={value} title={zone === 'utc' ? `${local} local time` : utc} className="whitespace-nowrap tabular-nums">{zone === 'utc' ? utc : local}</time>;
}
