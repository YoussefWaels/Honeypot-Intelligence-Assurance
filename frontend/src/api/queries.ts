import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { api, type Query } from './client';

export const useHoneypots = () => useQuery({ queryKey: ['honeypots'], queryFn: () => api.honeypots() });
export const useHoneypot = (id: string) => useQuery({ queryKey: ['honeypots', id], queryFn: () => api.honeypot(id) });
export const useLatestReport = (id: string) => useQuery({ queryKey: ['honeypots', id, 'latest-report'], queryFn: () => api.latestReport(id) });
export const useAssessments = (id: string, query: Query) => useQuery({ queryKey: ['assessments', id, query], queryFn: () => api.assessments(id, query), enabled: id !== '',
  // Keeps the table while paging, but never shows one honeypot's results under another's name.
  placeholderData: (previous, previousQuery) => previousQuery?.queryKey[1] === id ? previous : undefined });
export const useOverview = (query: Query) => useQuery({ queryKey: ['overview', query], queryFn: () => api.overview(query), placeholderData: keepPreviousData });
export const useEvents = (query: Query) => useQuery({ queryKey: ['events', query], queryFn: () => api.events(query), placeholderData: keepPreviousData });
export const useEvent = (id: string) => useQuery({ queryKey: ['event', id], queryFn: () => api.event(id) });
export const useAlerts = (query: Query) => useQuery({ queryKey: ['alerts', query], queryFn: () => api.alerts(query), placeholderData: keepPreviousData });
