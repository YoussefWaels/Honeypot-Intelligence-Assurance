import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createContext, use, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api, ApiError } from '@/api/client';
import type { Session } from '@/api/types';

type State =
  | { status: 'loading' | 'unavailable' }
  | { status: 'signed-out'; ended: boolean }
  | { status: 'signed-in'; session: Session };
interface SessionContext {
  state: State;
  signIn(username: string, password: string): Promise<void>;
  signOut(): Promise<void>;
  check(): Promise<void>;
}
const Context = createContext<SessionContext | null>(null);
export function useSession(): SessionContext {
  const context = use(Context);
  if (!context) throw new Error('SessionProvider is missing');
  return context;
}

export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 15_000,
        gcTime: 60_000,
        // Only a missing answer is worth repeating; the API's own errors would be the same again.
        retry: (failures, error) => failures < 1 && error instanceof ApiError && error.code === 'unreachable',
      },
    },
  });
}
/** The server measures idle time itself; this small delay makes sure it has expired there first. */
const GRACE_MS = 2000;

export function SessionProvider({ children }: { children: ReactNode }): ReactNode {
  const [state, setState] = useState<State>({ status: 'loading' });
  // A new client for each session, so nothing captured stays in memory for the next user.
  const [queries, setQueries] = useState(createQueryClient);
  const deadline = useRef({ idleMs: 0, idle: Infinity, absolute: Infinity });

  const signedOut = useCallback((ended: boolean) => {
    setState((current) => (current.status === 'signed-out' ? current : { status: 'signed-out', ended }));
    setQueries((old) => {
      old.clear();
      return createQueryClient();
    });
  }, []);
  const signedIn = useCallback((session: Session) => {
    const idleMs = Math.max(0, Date.parse(session.idleExpiresAt) - Date.now());
    deadline.current = { idleMs, idle: Date.now() + idleMs, absolute: Date.parse(session.expiresAt) };
    setState({ status: 'signed-in', session });
  }, []);

  const check = useCallback(async () => {
    try {
      const session = await api.session();
      if (session) signedIn(session);
      else signedOut(false);
    } catch {
      setState((current) => (current.status === 'signed-in' ? current : { status: 'unavailable' }));
    }
  }, [signedIn, signedOut]);

  useEffect(() => {
    api.onSessionEnd = () => signedOut(true);
    api.onActivity = () => {
      deadline.current.idle = Date.now() + deadline.current.idleMs;
    };
    void check();
    return () => {
      api.onSessionEnd = () => {};
      api.onActivity = () => {};
    };
  }, [check, signedOut]);

  // Clears the screen when the session has expired, even if nobody touches the page.
  const active = state.status === 'signed-in';
  useEffect(() => {
    if (!active) return;
    let checking = false;
    const verify = async (): Promise<void> => {
      if (checking || Date.now() < Math.min(deadline.current.idle, deadline.current.absolute) + GRACE_MS) return;
      checking = true;
      // Another tab may have kept the session alive, so ask the server.
      const session = await api.session().catch(() => null);
      checking = false;
      if (session) signedIn(session);
      else signedOut(true);
    };
    const timer = setInterval(() => {
      void verify();
    }, 5000);
    const onVisible = (): void => {
      if (!document.hidden) void verify();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [active, signedIn, signedOut]);

  const value = useMemo<SessionContext>(
    () => ({
      state,
      check,
      signIn: async (username, password) => {
        signedIn(await api.signIn(username, password));
      },
      signOut: async () => {
        try {
          await api.signOut();
        } catch (error) {
          if (!(error instanceof ApiError && error.status === 401)) throw error;
        }
        // The session is already gone after a 401; either way the user asked to leave.
        setState({ status: 'signed-out', ended: false });
        signedOut(false);
      },
    }),
    [state, check, signedIn, signedOut],
  );
  return (
    <Context value={value}>
      <QueryClientProvider client={queries}>{children}</QueryClientProvider>
    </Context>
  );
}
