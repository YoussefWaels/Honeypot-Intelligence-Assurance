import { Activity, Bell, LayoutDashboard, LogOut, Menu, Server, ShieldCheck } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router';
import { errorMessage } from '@/api/client';
import { cn } from '@/lib/utils';
import { useSession } from '@/session/session';
import { useZone } from './time';
import { Button } from './ui/button';
import { Sheet } from './ui/sheet';

const ITEMS = [['/', 'Overview', LayoutDashboard], ['/honeypots', 'Honeypots', Server], ['/events', 'Events', Activity], ['/alerts', 'Alerts', Bell], ['/assurance', 'Assurance', ShieldCheck]] as const;
function Navigation({ onNavigate }: { onNavigate?: () => void }): ReactNode {
  return <nav aria-label="Main"><ul className="space-y-1">{ITEMS.map(([to, label, Icon]) => <li key={to}>
    <NavLink to={to} end={to === '/'} onClick={onNavigate} className={({ isActive }) => cn('flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium', isActive ? 'bg-accent text-accent-foreground' : 'text-muted-foreground hover:bg-border/50 hover:text-foreground')}>
      <Icon className="size-4 shrink-0" aria-hidden />{label}</NavLink></li>)}</ul></nav>;
}
function ZoneSwitch(): ReactNode {
  const { zone, setZone } = useZone();
  return <div role="group" aria-label="Show times in" className="flex rounded-md border border-input p-0.5 text-xs">{(['local', 'utc'] as const).map((value) =>
    <button key={value} type="button" aria-pressed={zone === value} onClick={() => { setZone(value); }} className={cn('whitespace-nowrap rounded px-2 py-1 font-medium', zone === value ? 'bg-accent text-accent-foreground' : 'text-muted-foreground hover:text-foreground')}>{value === 'utc' ? 'UTC' : 'Local time'}</button>)}</div>;
}

export function Layout(): ReactNode {
  const { state, signOut } = useSession(), [menu, setMenu] = useState(false), [leaving, setLeaving] = useState(false), [error, setError] = useState<string | null>(null), navigate = useNavigate();
  const username = state.status === 'signed-in' ? state.session.user.username : '';
  const leave = async (): Promise<void> => {
    setLeaving(true); setError(null);
    // The next user starts without this user's filters.
    try { await signOut(); void navigate('/', { replace: true }); } catch (failure) { setError(`You are still signed in. ${errorMessage(failure)}`); setLeaving(false); }
  };
  return <div className="flex min-h-dvh">
    <a href="#main" className="sr-only z-20 rounded-md bg-primary px-4 py-2 text-sm font-medium text-white focus:not-sr-only focus:fixed focus:top-3 focus:left-3">Skip to content</a>
    <aside className="sticky top-0 hidden h-dvh w-52 shrink-0 overflow-y-auto border-r bg-card p-4 lg:block">
      <p className="mb-6 px-3 pt-1 text-xl font-bold text-info"><abbr title="Honeypot Intelligence & Assurance" className="no-underline">HIA</abbr></p><Navigation /></aside>
    <div className="flex min-w-0 flex-1 flex-col">
      <div role="banner" className="sticky top-0 z-10 flex h-14 items-center gap-3 border-b bg-background px-4 sm:px-6">
        <Button variant="ghost" size="icon" className="lg:hidden" aria-label="Open menu" aria-haspopup="dialog" onClick={() => { setMenu(true); }}><Menu aria-hidden /></Button>
        <span className="text-lg font-bold text-info lg:hidden">HIA</span>
        <div className="ml-auto flex min-w-0 items-center gap-3"><ZoneSwitch />
          <span className="hidden min-w-0 truncate text-sm text-subtle sm:block"><span className="sr-only">Signed in as </span>{username}</span>
          <Button variant="outline" size="sm" disabled={leaving} onClick={() => { void leave(); }}><LogOut aria-hidden /><span className="max-sm:sr-only">Sign out</span></Button></div>
      </div>
      {error && <p role="alert" className="border-b bg-card px-6 py-2 text-sm text-danger">{error}</p>}
      <main id="main" tabIndex={-1} className="mx-auto w-full max-w-7xl flex-1 space-y-6 p-4 outline-none sm:p-6"><Outlet /></main>
    </div>
    {menu && <Sheet title="Menu" side="left" onClose={() => { setMenu(false); }}><Navigation onNavigate={() => { setMenu(false); }} /><p className="mt-6 border-t pt-4 text-sm text-muted-foreground sm:hidden">Signed in as {username}</p></Sheet>}
  </div>;
}
