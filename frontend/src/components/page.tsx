import { ChevronLeft } from 'lucide-react';
import { useEffect, useRef, type ReactNode } from 'react';
import { Link, NavLink, type LinkProps } from 'react-router';
import { cn } from '@/lib/utils';

/** New pages receive the focus, so keyboard and screen reader users start at the top. `name` is for the browser tab if the title states a result. */
export function PageTitle({ title, name = title }: { title: string; name?: string }): ReactNode {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    document.title = `${name} - HIA Workbench`;
  }, [name]);
  useEffect(() => {
    heading.current?.focus({ preventScroll: true });
    window.scrollTo?.(0, 0);
  }, []);
  return (
    <h1
      ref={heading}
      tabIndex={-1}
      className="font-display text-[32px] leading-[1.15] font-[650] tracking-[-0.015em] text-balance outline-none [overflow-wrap:anywhere]"
    >
      {title}
    </h1>
  );
}
export function PageHeader({
  title,
  name,
  subtitle,
  actions,
}: {
  title: string;
  name?: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
}): ReactNode {
  return (
    <header className="no-print flex flex-wrap items-end justify-between gap-x-8 gap-y-4">
      <div className="min-w-0">
        <PageTitle title={title} name={name} />
        {subtitle && <div className="mt-2 max-w-[70ch] text-text-muted">{subtitle}</div>}
      </div>
      {actions}
    </header>
  );
}
/** The parts of one page, each with its own address. */
export function Tabs({
  label,
  items,
}: {
  label: string;
  items: Array<{ to: string; text: string; end?: boolean }>;
}): ReactNode {
  return (
    <nav aria-label={label} className="no-print inline-flex w-fit rounded-control bg-sidebar p-[3px] text-sm">
      {items.map(({ to, text, end }) => (
        <NavLink
          key={to}
          to={to}
          end={end}
          className={({ isActive }) =>
            cn(
              'inline-flex min-h-[34px] items-center whitespace-nowrap rounded-[6px] px-3',
              isActive ? 'bg-[#2d535f] font-semibold text-white' : 'text-subtle hover:text-white',
            )
          }
        >
          {text}
        </NavLink>
      ))}
    </nav>
  );
}
export function BackLink({ children, ...props }: LinkProps): ReactNode {
  return (
    <Link {...props} className="link inline-flex w-fit items-center gap-1.5">
      <ChevronLeft aria-hidden className="size-4.5" />
      {children}
    </Link>
  );
}
export function Facts({ items, className }: { items: Array<[string, ReactNode]>; className?: string }): ReactNode {
  return (
    <dl className={cn('divide-y', className)}>
      {items.map(([name, value]) => (
        <div key={name} className="grid gap-x-3 gap-y-0.5 py-2 sm:grid-cols-[8.5rem_minmax(0,1fr)]">
          <dt className="text-text-muted">{name}</dt>
          <dd className="min-w-0 [overflow-wrap:anywhere]">{value}</dd>
        </div>
      ))}
    </dl>
  );
}
/** The most frequent values of one kind. The rest of the total is one line, so a cut list does not look complete. */
export function CountBars({
  items,
  total,
  name,
}: {
  items: ReadonlyArray<{ value: string | null; count: number }>;
  total: number;
  name: (value: string) => string;
}): ReactNode {
  const most = items[0]?.count ?? 1,
    rest = total - items.reduce((sum, { count }) => sum + count, 0);
  return (
    <>
      <Bars>
        {items.map(({ value, count }) => (
          <BarRow
            key={String(value)}
            label={value === null ? 'Not available' : name(value)}
            count={count}
            share={count / most}
          />
        ))}
      </Bars>
      {rest > 0 && (
        <p className="mt-3.5 flex justify-between text-sm text-text-muted">
          <span>All others</span>
          <span className="tabular-nums">{rest.toLocaleString()}</span>
        </p>
      )}
    </>
  );
}
export function Bars({ children }: { children: ReactNode }): ReactNode {
  return <ul className="grid gap-3.5">{children}</ul>;
}
/** One labelled bar. `share` is 0 to 1 of the longest one. */
export function BarRow({
  label,
  count,
  share,
  color = '#d99a22',
}: {
  label: ReactNode;
  count: number;
  share: number;
  color?: string;
}): ReactNode {
  return (
    <li className="grid grid-cols-[minmax(0,1fr)_auto] items-baseline gap-x-3 gap-y-[5px]">
      <span className="min-w-0 truncate">{label}</span>
      <span className="tabular-nums">{count.toLocaleString()}</span>
      <span aria-hidden className="col-span-2 h-1.5 overflow-hidden rounded-[3px] bg-selected">
        <span
          className="block h-full rounded-r-[3px]"
          style={{ background: color, width: `${Math.max(1, share * 100)}%` }}
        />
      </span>
    </li>
  );
}
