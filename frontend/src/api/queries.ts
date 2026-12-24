import { keepPreviousData, useQueries, useQuery, type QueryClient } from '@tanstack/react-query';
import { api, type Query } from './client';
import type { EventActivity, HoneypotOperation, Overview, Week } from './types';

export const useHoneypots = () => useQuery({ queryKey: ['honeypots'], queryFn: () => api.honeypots() });
/** An instance's registered name, also after it was removed, or its ID. */
export function useHoneypotName(): (instanceId: string) => string {
  const { data } = useHoneypots();
  return (instanceId) =>
    [...(data?.items ?? []), ...(data?.removed ?? [])].find((honeypot) => honeypot.instanceId === instanceId)?.name ??
    instanceId;
}
export const useHoneypot = (id: string) => useQuery({ queryKey: ['honeypots', id], queryFn: () => api.honeypot(id) });
export const useHoneypotTemplates = () =>
  useQuery({ queryKey: ['honeypot-templates'], queryFn: () => api.honeypotTemplates(), staleTime: 0 });
export const OPERATIONS_KEY = ['honeypot-operations'];
const OPERATIONS_POLL_MS = 3000;
export const unfinished = ({ state }: HoneypotOperation): boolean => state === 'pending' || state === 'running';
/** The server ends every operation after a limit, so this does not go on forever. */
export const useHoneypotOperations = () =>
  useQuery({
    queryKey: OPERATIONS_KEY,
    queryFn: () => api.honeypotOperations(),
    refetchInterval: ({ state }) => (state.data?.items.some(unfinished) ? OPERATIONS_POLL_MS : false),
  });
/** Loads the honeypots after an operation that ended while the page was only waiting, so this does not count as activity either. */
export async function refreshHoneypots(queries: QueryClient, ids: string[]): Promise<void> {
  await Promise.allSettled([
    queries.fetchQuery({ queryKey: ['honeypots'], queryFn: () => api.honeypots(true), staleTime: 0 }),
    ...ids
      .filter((id) => queries.getQueryData(['honeypots', id]))
      .map((id) =>
        queries.fetchQuery({ queryKey: ['honeypots', id], queryFn: () => api.honeypot(id, true), staleTime: 0 }),
      ),
  ]);
}
export const useLatestReport = (id: string) =>
  useQuery({ queryKey: ['honeypots', id, 'latest-report'], queryFn: () => api.latestReport(id) });
/** The same for several honeypots, in their order. */
export const useLatestReports = (ids: string[]) =>
  useQueries({
    queries: ids.map((id) => ({ queryKey: ['honeypots', id, 'latest-report'], queryFn: () => api.latestReport(id) })),
  });
export const useAssessments = (id: string, query: Query, background = false) =>
  useQuery({
    queryKey: ['assessments', id, query],
    queryFn: () => api.assessments(id, query, background),
    enabled: id !== '',
    // Keeps the table while paging, but never shows one honeypot's results under another's name.
    placeholderData: (previous, previousQuery) => (previousQuery?.queryKey[1] === id ? previous : undefined),
  });
export const useReport = (id: string) => useQuery({ queryKey: ['report', id], queryFn: () => api.report(id) });
export const useComparison = (first: string, second: string, enabled: boolean) =>
  useQuery({ queryKey: ['comparison', first, second], queryFn: () => api.comparison(first, second), enabled });
export const requestKey = (id: string) => ['assessment-request', id];
export const useLatestRequest = (id: string, pollMs: (state: string | undefined) => number | false) =>
  useQuery({
    queryKey: requestKey(id),
    queryFn: () => api.latestRequest(id),
    refetchInterval: ({ state }) => pollMs(state.data?.request?.state),
  });
/** Loads the results of an assessment that ended while the page was only waiting, so this does not count as activity either. */
export async function refreshAssurance(queries: QueryClient, id: string): Promise<void> {
  await queries.invalidateQueries({ queryKey: ['assessments', id], refetchType: 'none' });
  await Promise.allSettled([
    queries.fetchQuery({ queryKey: ['honeypots'], queryFn: () => api.honeypots(true), staleTime: 0 }),
    queries.fetchQuery({
      queryKey: ['honeypots', id, 'latest-report'],
      queryFn: () => api.latestReport(id, true),
      staleTime: 0,
    }),
  ]);
}
export const useOverview = (query: Query) =>
  useQuery({
    queryKey: ['overview', query],
    queryFn: () => api.overview(query),
    placeholderData: sameZone<Overview>(query),
  });
/** Old data stays while new data loads, but not in another time zone, where its days would start at the wrong hour. */
function sameZone<T>(query: Query) {
  return (previous: T | undefined, { queryKey }: { queryKey: readonly unknown[] } = { queryKey: [] }): T | undefined =>
    (queryKey[1] as Query | undefined)?.timeZone === query.timeZone ? previous : undefined;
}
export const useWeek = (query: Query) =>
  useQuery({ queryKey: ['week', query], queryFn: () => api.week(query), placeholderData: sameZone<Week>(query) });
export const useEventActivity = (query: Query) =>
  useQuery({
    queryKey: ['event-activity', query],
    queryFn: () => api.eventActivity(query),
    placeholderData: sameZone<EventActivity>(query),
  });
export const useAlertSource = (id: string) =>
  useQuery({ queryKey: ['alert-source', id], queryFn: () => api.alertSource(id) });
export const useSourceActivity = (query: Query) =>
  useQuery({ queryKey: ['source-activity', query], queryFn: () => api.sourceActivity(query) });
export const useActivityReport = (query: Query, enabled: boolean) =>
  useQuery({ queryKey: ['activity-report', query], queryFn: () => api.activityReport(query), enabled });
export const useEvents = (query: Query) =>
  useQuery({ queryKey: ['events', query], queryFn: () => api.events(query), placeholderData: keepPreviousData });
export const useEventFilters = () =>
  useQuery({ queryKey: ['event-filters'], queryFn: () => api.eventFilters(), staleTime: 300_000 });
export const useAlert = (id: string) => useQuery({ queryKey: ['alert', id], queryFn: () => api.alert(id) });
export const useEvent = (id: string) => useQuery({ queryKey: ['event', id], queryFn: () => api.event(id) });
export const useAlerts = (query: Query) =>
  useQuery({ queryKey: ['alerts', query], queryFn: () => api.alerts(query), placeholderData: keepPreviousData });
export const useCorrelations = (id: string, includeTestActivity: boolean) =>
  useQuery({
    queryKey: ['correlations', id, includeTestActivity],
    queryFn: () => api.correlations(id, { includeTestActivity }),
  });
export const useDetectionRules = () => useQuery({ queryKey: ['detection-rules'], queryFn: () => api.detectionRules() });
export const RETENTION_KEY = ['retention'];
export const useRetention = () => useQuery({ queryKey: RETENTION_KEY, queryFn: () => api.retention() });
export const useRuleHistory = (key: string) =>
  useQuery({ queryKey: ['detection-rules', key, 'revisions'], queryFn: () => api.ruleHistory(key) });
