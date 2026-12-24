import { notifyManager, useQueryClient, useIsFetching } from '@tanstack/react-query';
import {
  Bell,
  FileText,
  LayoutDashboard,
  List,
  LogOut,
  RefreshCw,
  Server,
  Settings,
  ShieldCheck,
  type LucideIcon,
} from 'lucide-react';
import { useState, useSyncExternalStore, type ReactNode } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router';
import { errorMessage } from '@/api/client';
import { useAlerts, useHoneypots } from '@/api/queries';
import { DEFAULT_SEARCH, toAlertQuery } from '@/lib/search';
import { formatTime } from '@/lib/time';
import { cn } from '@/lib/utils';
import { useSession } from '@/session/session';
import { Choice } from './filters';
import { Logo } from './logo';
import { useZone } from './time';
import { Button } from './ui/button';

type Item = { to: string; label: string; icon: LucideIcon; count?: { value: number; name: string } };
function Navigation(): ReactNode {
  const { zone } = useZone(),
    alerts = useAlerts({ ...toAlertQuery(DEFAULT_SEARCH, zone), limit: 25, cursor: undefined }),
    honeypots = useHoneypots();
  // Shown only when it is known; a failed request is not zero.
  const raised = alerts.isError ? 0 : (alerts.data?.total ?? 0);
  const review = honeypots.isError
    ? 0
    : (honeypots.data?.items.reduce(
        (sum, { latestAssessment }) =>
          sum +
          (latestAssessment
            ? latestAssessment.counts.Failed + latestAssessment.counts.Warning + latestAssessment.counts['Not Assessed']
            : 0),
        0,
      ) ?? 0);
  const groups: Array<[string | null, Item[]]> = [
    [null, [{ to: '/', label: 'Overview', icon: LayoutDashboard }]],
    [
      'Attack intelligence',
      [
        { to: '/events', label: 'Events', icon: List },
        {
          to: '/alerts',
          label: 'Alerts',
          icon: Bell,
          count: {
            value: raised,
            name: `${raised.toLocaleString()} ${raised === 1 ? 'alert' : 'alerts'} in the last 7 days`,
          },
        },
      ],
    ],
    [
      'Honeypot assurance',
      [
        { to: '/honeypots', label: 'Honeypots', icon: Server },
        {
          to: '/assurance',
          label: 'Assurance',
          icon: ShieldCheck,
          count: { value: review, name: `${review} ${review === 1 ? 'check' : 'checks'} to review` },
        },
      ],
    ],
    ['Reporting', [{ to: '/report', label: 'Report', icon: FileText }]],
    ['System', [{ to: '/settings', label: 'Settings', icon: Settings }]],
  ];
  return (
    <nav aria-label="Main" className="flex flex-col gap-0.5 max-nav:flex-row max-nav:flex-wrap">
      {groups.map(([group, items]) => (
        <div key={group} role={group ? 'group' : undefined} aria-label={group ?? undefined} className="contents">
          {group && (
            <p aria-hidden className="px-3 pt-[18px] pb-1.5 text-xs text-text-muted max-nav:hidden">
              {group}
            </p>
          )}
          {items.map(({ to, label, icon: Icon, count }) => (
            <NavLink
              key={to}
              to={to}
              end={to === '/'}
              className={({ isActive }) =>
                cn(
                  'flex min-h-11 items-center gap-3 rounded-control px-3 max-nav:gap-2 max-nav:px-2.5',
                  isActive ? 'bg-selected font-semibold text-white' : 'text-subtle hover:bg-panel',
                )
              }
            >
              <Icon className="size-5 shrink-0" strokeWidth={1.8} aria-hidden />
              <span>{label}</span>
              {count !== undefined && count.value > 0 && (
                <span className="ml-auto text-xs font-semibold max-nav:ml-0.5">
                  <span aria-hidden>{count.value.toLocaleString()}</span>
                  <span className="sr-only">, {count.name}</span>
                </span>
              )}
            </NavLink>
          ))}
        </div>
      ))}
    </nav>
  );
}

/** When the data on this page last arrived. Repeated background questions do not count. */
function useUpdated(): number {
  const cache = useQueryClient().getQueryCache();
  return useSyncExternalStore(
    (changed) => cache.subscribe(notifyManager.batchCalls(changed)),
    () =>
      Math.max(
        0,
        ...cache
          .getAll()
          .filter(
            (query) =>
              query.isActive() &&
              query.queryKey[0] !== 'assessment-request' &&
              query.queryKey[0] !== 'honeypot-operations',
          )
          .map(({ state }) => state.dataUpdatedAt),
      ),
  );
}
function TopBar(): ReactNode {
  const { zone, setZone } = useZone(),
    queries = useQueryClient(),
    busy = useIsFetching() > 0,
    updated = useUpdated();
  return (
    <div className="no-print mb-[22px] flex flex-wrap items-center justify-end gap-x-3.5 gap-y-2.5">
      <span className="mr-auto text-sm text-text-muted">
        {updated > 0 && `Updated ${formatTime(new Date(updated).toISOString(), zone)}`}
      </span>
      <Choice label="Show times in" value={zone} options={{ local: 'Local time', utc: 'UTC' }} onChange={setZone} />
      <Button
        variant="outline"
        aria-disabled={busy}
        className="aria-disabled:opacity-100"
        onClick={() => {
          if (!busy) void queries.invalidateQueries();
        }}
      >
        <RefreshCw aria-hidden />
        Refresh
      </Button>
    </div>
  );
}

export function Layout(): ReactNode {
  const { state, signOut } = useSession(),
    [leaving, setLeaving] = useState(false),
    [error, setError] = useState<string | null>(null),
    navigate = useNavigate();
  const username = state.status === 'signed-in' ? state.session.user.username : '';
  const leave = async (): Promise<void> => {
    setLeaving(true);
    setError(null);
    // The next user starts without this user's filters.
    try {
      await signOut();
      void navigate('/', { replace: true });
    } catch (failure) {
      setError(`You are still signed in. ${errorMessage(failure)}`);
      setLeaving(false);
    }
  };
  return (
    <div className="flex min-h-dvh max-nav:flex-col">
      <a
        href="#main"
        className="no-print sr-only z-20 rounded-control bg-text px-4 py-2 font-medium text-ink focus:not-sr-only focus:fixed focus:top-3 focus:left-3"
      >
        Skip to content
      </a>
      <aside className="no-print shrink-0 bg-sidebar nav:w-[236px]">
        <div className="flex flex-col px-3 py-[22px] nav:sticky nav:top-0 nav:h-dvh nav:overflow-y-auto max-nav:py-3">
          <p className="flex items-center gap-3 px-3 pt-1 pb-5 max-nav:pb-1.5">
            <Logo />
            <abbr title="Honeypot Intelligence & Assurance" className="font-display text-[25px] font-bold no-underline">
              HIA
            </abbr>
          </p>
          <Navigation />
          <div className="mt-[26px] border-t border-selected pt-3 nav:mt-auto max-nav:mt-1 max-nav:flex max-nav:flex-wrap max-nav:items-center max-nav:justify-between max-nav:pt-1">
            <p className="truncate px-3 py-1 text-sm text-text-muted">
              <span className="sr-only">Signed in as </span>
              {username}
            </p>
            <button
              type="button"
              disabled={leaving}
              onClick={() => {
                void leave();
              }}
              className="flex min-h-11 w-full items-center gap-3 rounded-control px-3 text-left text-subtle hover:bg-panel max-nav:w-auto"
            >
              <LogOut className="size-5 shrink-0" strokeWidth={1.8} aria-hidden />
              Sign out
            </button>
            {error && (
              <p role="alert" className="px-3 py-2 text-sm text-failed">
                {error}
              </p>
            )}
          </div>
        </div>
      </aside>
      <div className="min-w-0 flex-1 px-[clamp(16px,2.5vw,36px)] pt-[22px] pb-12 print:p-0">
        <div className="max-w-[1240px] print:max-w-none">
          <TopBar />
          <main id="main" tabIndex={-1} className="grid grid-cols-[minmax(0,1fr)] gap-[26px] outline-none">
            <Outlet />
          </main>
        </div>
      </div>
    </div>
  );
}
