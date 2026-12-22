import { Router, type Response } from 'express';
import type { AssuranceManagement } from '../assurance/management.js';
import { RULE, type AlertRepository } from '../intelligence/alerts.js';
import type { CorrelationRepository } from '../intelligence/correlation.js';
import type { DetectionSettingsRepository } from '../intelligence/detection.js';
import { MAX_COUNT, type EventRepository } from '../intelligence/events.js';
import type { AnalysisFilter } from '../intelligence/filters.js';
import type { IntelligenceRepository } from '../intelligence/repository.js';
import { listHoneypots } from './honeypots.js';
import { alertCorrelationsQuery, alertsQuery, ApiError, comparisonQuery, correlationsQuery, emptyQuery, encodeCursor, eventsQuery, historyQuery, idSchema,
  overviewQuery, parse, settingsBody, toFilter } from './validation.js';

export interface WebServices {
  statistics: Pick<IntelligenceRepository, 'statistics' | 'activity'>;
  events: Pick<EventRepository, 'list' | 'count' | 'relation' | 'filterValues' | 'find' | 'findRaw'>;
  alerts: Pick<AlertRepository, 'list' | 'count' | 'find' | 'forEvent'>;
  correlation: Pick<CorrelationRepository, 'correlate'>;
  settings: Pick<DetectionSettingsRepository, 'current' | 'history' | 'update'>;
  assurance: Pick<AssuranceManagement, 'listInstances' | 'requestAssessment' | 'getRequest' | 'getLatestRequest' | 'getReport' | 'getLatestReport' | 'listHistory' | 'compare'>;
}
export type Audit = (response: Response, action: string, details: Record<string, string>) => void;

const HOURLY_RANGE_MS = 3 * 86_400_000, HOUR_MS = 3_600_000;
const RECENT_ALERTS = 5, MAX_BREAKDOWN = 20, MAX_EVIDENCE = 100, MAX_REVISIONS = 50;

/** Every route here is mounted behind authentication, the role check and CSRF protection. */
export function createRoutes({ statistics, events, alerts, correlation, settings, assurance }: WebServices, audit: Audit, now: () => number): Router {
  const router = Router();
  const found = <T>(value: T | null): T => { if (value === null) throw new ApiError(404, 'not_found'); return value; };

  router.get('/overview', async (request, response) => {
    const query = parse(overviewQuery, request.query), filter = toFilter(query);
    const hourly = query.from !== undefined && Date.parse(query.to ?? new Date(now()).toISOString()) - Date.parse(query.from) <= HOURLY_RANGE_MS;
    const bucket = hourly ? 'hour' : 'day';
    const period = { from: query.from, to: query.to, includeTestActivity: query.includeTestActivity };
    const totals = await statistics.statistics(filter), points = await statistics.activity(filter, bucket);
    const recent = await alerts.list(period, RECENT_ALERTS), honeypots = await listHoneypots(assurance, now());
    const breakdown = (kind: string): Array<{ value: string | null; count: number }> => totals.breakdown.filter((b) => b.kind === kind)
      .map(({ value, count }) => ({ value, count: Number(count) })).sort((a, b) => b.count - a.count).slice(0, MAX_BREAKDOWN);
    response.json({ from: query.from ?? null, to: query.to ?? null, includesTestActivity: query.includeTestActivity,
      totals: { events: Number(totals.total), uniqueSourceIps: Number(totals.uniqueSourceIps), honeypots: honeypots.length, alerts: await alerts.count(period) },
      activity: { bucket, points },
      breakdown: { instances: breakdown('instances'), categories: breakdown('categories'), services: breakdown('services'), eventTypes: breakdown('eventTypes') },
      recentAlerts: recent.items,
      honeypots: honeypots.map(({ instanceId, name, honeypotType, status, statusReason, statusAsOf, latestAssessment }) =>
        ({ instanceId, name, honeypotType, status, statusReason, statusAsOf, latestAssessment })) });
  });

  router.get('/events', async (request, response) => {
    const { eventType, limit, cursor, order, relatedTo, relation, ...query } = parse(eventsQuery, request.query);
    // The shared address or session is looked up here, so that a caller never has to put it in an address.
    const related = relatedTo && relation ? found(await events.relation(relatedTo, relation)) : undefined;
    const search = { filters: toFilter(query), eventTypes: eventType, related };
    const page = await events.list({ ...search, limit, after: cursor, order }), total = await events.count(search);
    response.json({ items: page.items, nextCursor: encodeCursor(page.next), total, totalIsMinimum: total === MAX_COUNT, includesTestActivity: query.includeTestActivity });
  });
  router.get('/event-filters', async (request, response) => {
    parse(emptyQuery, request.query);
    response.json(await events.filterValues());
  });
  router.get('/events/:id', async (request, response) => {
    parse(emptyQuery, request.query);
    const event = found(await events.find(parse(idSchema, request.params.id)));
    response.json({ ...event, alerts: await alerts.forEvent(event.eventId) });
  });
  router.get('/events/:id/raw', async (request, response) => {
    parse(emptyQuery, request.query);
    const raw = found(await events.findRaw(parse(idSchema, request.params.id)));
    audit(response, 'raw event viewed', { eventId: raw.eventId });
    response.json({ ...raw, warning: 'Unmasked captured data. It can contain credentials and hostile text.' });
  });

  router.get('/alerts', async (request, response) => {
    const query = parse(alertsQuery, request.query);
    const filter = { from: query.from, to: query.to, sourceIps: query.sourceIp, instanceIds: query.instanceId, severities: query.severity, includeTestActivity: query.includeTestActivity };
    const page = await alerts.list(filter, query.limit, query.cursor);
    response.json({ items: page.items, nextCursor: encodeCursor(page.next), total: await alerts.count(filter), includesTestActivity: query.includeTestActivity });
  });
  router.get('/alerts/:id', async (request, response) => {
    parse(emptyQuery, request.query);
    response.json(found(await alerts.find(parse(idSchema, request.params.id))));
  });

  const correlate = async (filters: AnalysisFilter, page: { windowSeconds: number; limit: number; offset: number }): Promise<object> => {
    const { correlations } = await correlation.correlate({ filters, windowSeconds: page.windowSeconds });
    const end = page.offset + page.limit;
    return { from: filters.from, to: filters.to, windowSeconds: page.windowSeconds, includesTestActivity: filters.scope === 'all', total: correlations.length,
      nextOffset: end < correlations.length ? end : null,
      items: correlations.slice(page.offset, end).map((group) => ({ ...group, evidence: group.evidence.slice(0, MAX_EVIDENCE), evidenceTruncated: group.evidence.length > MAX_EVIDENCE })) };
  };
  /** Activity from the alert's source IP across honeypots, from an hour before to an hour after it. */
  router.get('/alerts/:id/correlations', async (request, response) => {
    const query = parse(alertCorrelationsQuery, request.query);
    const alert = found(await alerts.find(parse(idSchema, request.params.id)));
    response.json(await correlate({ scope: query.includeTestActivity ? 'all' : 'exclude-known-test', sourceIps: [alert.sourceIp],
      from: new Date(Date.parse(alert.observedFrom) - HOUR_MS).toISOString(), to: new Date(Date.parse(alert.observedTo) + HOUR_MS).toISOString() }, query));
  });
  router.get('/correlations', async (request, response) => {
    const query = parse(correlationsQuery, request.query);
    response.json(await correlate(toFilter(query), query));
  });

  router.get('/detection-settings', async (request, response) => {
    parse(emptyQuery, request.query);
    response.json({ rule: RULE, ...await settings.current() });
  });
  router.get('/detection-settings/revisions', async (request, response) => {
    parse(emptyQuery, request.query);
    response.json({ items: await settings.history(MAX_REVISIONS) });
  });
  router.put('/detection-settings', async (request, response) => {
    parse(emptyQuery, request.query);
    const { baseRevisionId, ...values } = parse(settingsBody, request.body);
    const updated = await settings.update(baseRevisionId, values);
    if (!updated) throw new ApiError(409, 'settings_changed');
    if (updated.revisionId !== baseRevisionId) audit(response, 'detection settings changed', { revisionId: updated.revisionId });
    response.json({ rule: RULE, ...updated });
  });

  router.get('/honeypots', async (request, response) => {
    parse(emptyQuery, request.query);
    response.json({ items: await listHoneypots(assurance, now()) });
  });
  router.get('/honeypots/:id', async (request, response) => {
    parse(emptyQuery, request.query);
    response.json(found((await listHoneypots(assurance, now())).find((honeypot) => honeypot.instanceId === request.params.id) ?? null));
  });

  router.post('/honeypots/:id/assessment-requests', async (request, response) => {
    parse(emptyQuery, request.query);
    // The honeypot is the only choice a caller has; anything else in the body is refused rather than ignored.
    parse(emptyQuery, request.body ?? {});
    const created = await assurance.requestAssessment(request.params.id);
    audit(response, 'assessment requested', { requestId: created.requestId });
    response.status(202).json(created);
  });
  router.get('/honeypots/:id/assessment-requests/latest', async (request, response) => {
    parse(emptyQuery, request.query);
    response.json({ request: await assurance.getLatestRequest(request.params.id) });
  });
  router.get('/assessment-requests/:id', async (request, response) => {
    parse(emptyQuery, request.query);
    response.json(await assurance.getRequest(parse(idSchema, request.params.id)));
  });
  router.get('/honeypots/:id/assessments', async (request, response) => {
    const { limit, before } = parse(historyQuery, request.query);
    const items = await assurance.listHistory(request.params.id, { limit, before });
    response.json({ items, nextBefore: items.length === limit ? items.at(-1)!.assessmentId : null });
  });
  router.get('/honeypots/:id/assessments/latest', async (request, response) => {
    parse(emptyQuery, request.query);
    // Null when it has never been assessed; an unknown honeypot is not found.
    response.json({ report: await assurance.getLatestReport(request.params.id) });
  });
  router.get('/assessments/comparison', async (request, response) => {
    const { first, second } = parse(comparisonQuery, request.query);
    response.json(await assurance.compare(first, second));
  });
  router.get('/assessments/:id', async (request, response) => {
    parse(emptyQuery, request.query);
    response.json(await assurance.getReport(parse(idSchema, request.params.id)));
  });
  return router;
}
