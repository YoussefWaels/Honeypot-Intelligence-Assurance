import { Router, type Response } from 'express';
import { MAX_REPORT_ALERTS, type ReportRepository } from '../intelligence/report.js';
import type { InsightsRepository } from '../intelligence/insights.js';
import { exportName, writeCsv } from './csv.js';
import type { AssuranceManagement } from '../assurance/management.js';
import { burstOf, type AlertRepository, type Burst } from '../intelligence/alerts.js';
import type { CorrelationRepository } from '../intelligence/correlation.js';
import type { CurrentRule, DetectionSettingsRepository } from '../intelligence/detection.js';
import { RULES, ruleByKey, settingsSchemaFor, type Rule } from '../intelligence/rules.js';
import { MAX_COUNT, type EventRepository, type EventSearch } from '../intelligence/events.js';
import type { AnalysisFilter } from '../intelligence/filters.js';
import type { IntelligenceRepository } from '../intelligence/repository.js';
import { MAX_ADDED_HONEYPOTS, TEMPLATES } from '../honeypots/templates.js';
import type { RetentionRepository } from '../retention/repository.js';
import { listHoneypots, type HoneypotOperations } from './honeypots.js';
import {
  alertCorrelationsQuery,
  alertsQuery,
  ApiError,
  comparisonQuery,
  correlationsQuery,
  emptyQuery,
  encodeCursor,
  eventActivityQuery,
  eventsQuery,
  exportBody,
  historyQuery,
  honeypotActionBody,
  idSchema,
  MAX_REPORT_MS,
  newHoneypotBody,
  overviewQuery,
  parse,
  reportQuery,
  retentionBody,
  ruleSettingsBody,
  sourceActivityQuery,
  toFilter,
  weekQuery,
} from './validation.js';

export interface WebServices {
  statistics: Pick<IntelligenceRepository, 'statistics' | 'activity'>;
  events: Pick<
    EventRepository,
    'list' | 'count' | 'activity' | 'ids' | 'exported' | 'relation' | 'filterValues' | 'find' | 'findRaw'
  >;
  insights: Pick<InsightsRepository, 'highlights' | 'source' | 'week' | 'checkResults'>;
  reports: Pick<ReportRepository, 'create'>;
  alerts: Pick<AlertRepository, 'list' | 'count' | 'find' | 'forEvent' | 'bursts' | 'byRule'>;
  correlation: Pick<CorrelationRepository, 'correlate'>;
  settings: Pick<DetectionSettingsRepository, 'current' | 'history' | 'update'>;
  assurance: Pick<
    AssuranceManagement,
    | 'listInstances'
    | 'requestAssessment'
    | 'getRequest'
    | 'getLatestRequest'
    | 'getReport'
    | 'getLatestReport'
    | 'listHistory'
    | 'compare'
  >;
  operations: HoneypotOperations;
  retention: Pick<RetentionRepository, 'current' | 'preview' | 'lastRun' | 'update'>;
}
export type Audit = (response: Response, action: string, details: Record<string, string>) => void;

const HOURLY_RANGE_MS = 3 * 86_400_000,
  HOUR_MS = 3_600_000,
  STRIP_HOURLY_MS = 8 * 86_400_000;
export const MAX_EXPORT_ROWS = 10_000;
const RECENT_ALERTS = 5,
  MAX_BREAKDOWN = 20,
  MAX_EVIDENCE = 100,
  MAX_REVISIONS = 50,
  MAX_OPERATIONS = 20;

/** Every route here is mounted behind authentication, the role check and CSRF protection. */
export function createRoutes(
  {
    statistics,
    events,
    insights,
    reports,
    alerts,
    correlation,
    settings,
    assurance,
    operations,
    retention,
  }: WebServices,
  audit: Audit,
  now: () => number,
): Router {
  const router = Router();
  const found = <T>(value: T | null): T => {
    if (value === null) throw new ApiError(404, 'not_found');
    return value;
  };

  /** The shared address or session is looked up here, so that a caller never has to put it in an address. */
  const toSearch = async ({
    eventType,
    relatedTo,
    relation,
    ...query
  }: Parameters<typeof toFilter>[0] & {
    eventType?: string[];
    relatedTo?: string;
    relation?: 'source' | 'session';
  }): Promise<EventSearch> => ({
    filters: toFilter(query),
    eventTypes: eventType,
    related: relatedTo && relation ? found(await events.relation(relatedTo, relation)) : undefined,
  });
  const withBursts = async <T extends Parameters<typeof burstOf>[0]>(
    items: T[],
  ): Promise<Array<T & { matches: Burst }>> => {
    const bursts = await alerts.bursts(items.map(({ alertId }) => alertId));
    return items.map((alert) => ({ ...alert, matches: burstOf(alert, bursts) }));
  };

  /** Always today and the six days before it, whatever period the page shows. */
  router.get('/overview/week', async (request, response) => {
    const { timeZone, includeTestActivity } = parse(weekQuery, request.query);
    response.json({
      ...(await insights.week(includeTestActivity, timeZone, now())),
      timeZone,
      includesTestActivity: includeTestActivity,
    });
  });
  router.get('/overview', async (request, response) => {
    const query = parse(overviewQuery, request.query),
      filter = toFilter(query);
    const hourly =
      query.from !== undefined &&
      Date.parse(query.to ?? new Date(now()).toISOString()) - Date.parse(query.from) <= HOURLY_RANGE_MS;
    const bucket = hourly ? 'hour' : 'day';
    const period = { from: query.from, to: query.to, includeTestActivity: query.includeTestActivity };
    const totals = await statistics.statistics(filter),
      points = await statistics.activity(filter, bucket, query.timeZone),
      { failedLogins, sources } = await insights.highlights(filter);
    const recent = await alerts.list(period, RECENT_ALERTS),
      honeypots = await listHoneypots(assurance, await operations.registered(), now());
    const breakdown = (kind: string): Array<{ value: string | null; count: number }> =>
      totals.breakdown
        .filter((b) => b.kind === kind)
        .map(({ value, count }) => ({ value, count: Number(count) }))
        .sort((a, b) => b.count - a.count)
        .slice(0, MAX_BREAKDOWN);
    response.json({
      from: query.from ?? null,
      to: query.to ?? null,
      includesTestActivity: query.includeTestActivity,
      totals: {
        events: Number(totals.total),
        uniqueSourceIps: Number(totals.uniqueSourceIps),
        failedLogins,
        honeypots: honeypots.length,
        alerts: await alerts.count(period),
      },
      activity: { bucket, points },
      breakdown: {
        instances: breakdown('instances'),
        categories: breakdown('categories'),
        services: breakdown('services'),
        eventTypes: breakdown('eventTypes'),
        sources,
      },
      recentAlerts: await withBursts(recent.items),
      honeypots: honeypots.map(
        ({ instanceId, name, honeypotType, status, statusReason, statusAsOf, latestAssessment }) => ({
          instanceId,
          name,
          honeypotType,
          status,
          statusReason,
          statusAsOf,
          latestAssessment,
        }),
      ),
    });
  });

  router.get('/events', async (request, response) => {
    const { limit, cursor, order, ...query } = parse(eventsQuery, request.query),
      search = await toSearch(query);
    const page = await events.list({ ...search, limit, after: cursor, order }),
      total = await events.count(search);
    response.json({
      items: page.items,
      nextCursor: encodeCursor(page.next),
      total,
      totalIsMinimum: total === MAX_COUNT,
      includesTestActivity: query.includeTestActivity,
    });
  });
  /** Matching events over time, and how many there are in the same period without the other filters. */
  router.get('/events/activity', async (request, response) => {
    const { timeZone, ...query } = parse(eventActivityQuery, request.query),
      search = await toSearch(query),
      { from, to } = query;
    const bucket =
      from !== undefined && Date.parse(to ?? new Date(now()).toISOString()) - Date.parse(from) <= STRIP_HOURLY_MS
        ? 'hour'
        : 'day';
    const points = await events.activity(search, bucket, timeZone),
      of = await events.count({ filters: toFilter({ from, to, includeTestActivity: query.includeTestActivity }) });
    response.json({
      from: from ?? null,
      to: to ?? null,
      bucket,
      points,
      of,
      ofIsMinimum: of === MAX_COUNT,
      includesTestActivity: query.includeTestActivity,
    });
  });
  let exporting = false;
  /** Reads only. It is a POST so that the filters are in the body and the CSRF token is checked. One file at a time limits the memory. */
  router.post('/events/export', async (request, response) => {
    parse(emptyQuery, request.query);
    const { order, ...query } = parse(exportBody, request.body),
      search = await toSearch(query);
    if (exporting) throw new ApiError(409, 'export_in_progress');
    exporting = true;
    try {
      const ids = await events.ids({ ...search, order, limit: MAX_EXPORT_ROWS + 1 });
      if (ids.length > MAX_EXPORT_ROWS) throw new ApiError(422, 'export_too_large');
      if (!ids.length) throw new ApiError(422, 'nothing_to_export');
      audit(response, 'events exported', { rows: String(ids.length) });
      response.set({
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="${exportName(now())}"`,
      });
      await writeCsv(response, events.exported(ids));
    } finally {
      exporting = false;
    }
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
    const filter = {
      from: query.from,
      to: query.to,
      sourceIps: query.sourceIp,
      instanceIds: query.instanceId,
      severities: query.severity,
      ruleKeys: query.rule,
      includeTestActivity: query.includeTestActivity,
    };
    const page = await alerts.list(filter, query.limit, query.cursor);
    response.json({
      items: await withBursts(page.items),
      nextCursor: encodeCursor(page.next),
      total: await alerts.count(filter),
      includesTestActivity: query.includeTestActivity,
    });
  });
  router.get('/alerts/:id', async (request, response) => {
    parse(emptyQuery, request.query);
    const [alert] = await withBursts([found(await alerts.find(parse(idSchema, request.params.id)))]),
      recorded = new Map<string, { username: string | null; password: string | null }>();
    for await (const batch of events.exported(alert!.evidence.map(({ eventId }) => eventId)))
      for (const { eventId, username, password } of batch) recorded.set(eventId, { username, password });
    response.json({
      ...alert,
      evidence: alert!.evidence.map((event) => ({
        ...event,
        username: null,
        password: null,
        ...recorded.get(event.eventId),
      })),
    });
  });
  /** Everything recorded from the alert's source IP, by honeypot and event type. */
  router.get('/alerts/:id/source', async (request, response) => {
    parse(emptyQuery, request.query);
    const alert = found(await alerts.find(parse(idSchema, request.params.id)));
    response.json({
      ...(await insights.source({
        scope: alert.includesTestActivity ? 'all' : 'exclude-known-test',
        sourceIps: [alert.sourceIp],
      })),
      sourceIp: alert.sourceIp,
      includesTestActivity: alert.includesTestActivity,
    });
  });

  /** The same for any source IP, also one without an alert. An address that was never seen has no events. */
  router.get('/source-activity', async (request, response) => {
    const { sourceIp, ...query } = parse(sourceActivityQuery, request.query);
    response.json({
      ...(await insights.source(toFilter({ ...query, sourceIp: [sourceIp] }))),
      sourceIp,
      includesTestActivity: query.includeTestActivity,
    });
  });

  router.get('/report', async (request, response) => {
    const { from, to, includeTestActivity } = parse(reportQuery, request.query),
      generatedAt = new Date(now()).toISOString(),
      end = to ?? generatedAt;
    const length = Date.parse(end) - Date.parse(from);
    if (length <= 0 || length > MAX_REPORT_MS) throw new ApiError(400, 'invalid_request', ['from']);
    response.json({
      generatedAt,
      ...(await reports.create({ from, to: end, includeTestActivity })),
      alertLimit: MAX_REPORT_ALERTS,
    });
  });

  const correlate = async (
    filters: AnalysisFilter,
    page: { windowSeconds: number; limit: number; offset: number },
  ): Promise<object> => {
    const { correlations } = await correlation.correlate({ filters, windowSeconds: page.windowSeconds });
    const end = page.offset + page.limit;
    return {
      from: filters.from,
      to: filters.to,
      windowSeconds: page.windowSeconds,
      includesTestActivity: filters.scope === 'all',
      total: correlations.length,
      nextOffset: end < correlations.length ? end : null,
      items: correlations
        .slice(page.offset, end)
        .map((group) => ({
          ...group,
          evidence: group.evidence.slice(0, MAX_EVIDENCE),
          evidenceTruncated: group.evidence.length > MAX_EVIDENCE,
        })),
    };
  };
  /** Activity from the alert's source IP across honeypots, from an hour before to an hour after it. */
  router.get('/alerts/:id/correlations', async (request, response) => {
    const query = parse(alertCorrelationsQuery, request.query);
    const alert = found(await alerts.find(parse(idSchema, request.params.id)));
    response.json(
      await correlate(
        {
          scope: query.includeTestActivity ? 'all' : 'exclude-known-test',
          sourceIps: [alert.sourceIp],
          from: new Date(Date.parse(alert.observedFrom) - HOUR_MS).toISOString(),
          to: new Date(Date.parse(alert.observedTo) + HOUR_MS).toISOString(),
        },
        query,
      ),
    );
  });
  router.get('/correlations', async (request, response) => {
    const query = parse(correlationsQuery, request.query);
    response.json(await correlate(toFilter(query), query));
  });

  const named = (key: string): Rule => found(ruleByKey(key) ?? null);
  const described = (
    {
      key,
      title,
      category,
      severity,
      kind,
      unit,
      units,
      threshold,
      windowSeconds,
      acrossHoneypots,
      explanation,
      meaning,
    }: Rule,
    { revisionId, enabled, createdAt, ...used }: CurrentRule,
  ): object => ({
    key,
    title,
    category,
    severity,
    kind,
    unit,
    units,
    acrossHoneypots: acrossHoneypots ?? false,
    explanation,
    meaning,
    limits: { threshold: [threshold.min, threshold.max], windowSeconds: [1, 86_400] },
    defaults: { threshold: threshold.value, windowSeconds },
    revisionId,
    enabled,
    threshold: used.threshold,
    windowSeconds: used.windowSeconds,
    createdAt,
  });
  /** Every rule with the settings in use, and how many operational alerts it has raised so far. */
  router.get('/detection-rules', async (request, response) => {
    parse(emptyQuery, request.query);
    const current = await settings.current(),
      raised = new Map<string, number>();
    for (const { key, count } of await alerts.byRule({ includeTestActivity: false }))
      raised.set(key, (raised.get(key) ?? 0) + count);
    response.json({
      items: RULES.map((rule, index) => ({ ...described(rule, current[index]!), alerts: raised.get(rule.key) ?? 0 })),
    });
  });
  router.get('/detection-rules/:key/revisions', async (request, response) => {
    parse(emptyQuery, request.query);
    // One more than is shown, to learn whether the list is cut.
    const revisions = await settings.history(named(request.params.key).key, MAX_REVISIONS + 1);
    response.json({ items: revisions.slice(0, MAX_REVISIONS), truncated: revisions.length > MAX_REVISIONS });
  });
  router.put('/detection-rules/:key', async (request, response) => {
    parse(emptyQuery, request.query);
    const rule = named(request.params.key),
      { baseRevisionId, ...body } = parse(ruleSettingsBody, request.body),
      values = parse(settingsSchemaFor(rule), body);
    const updated = await settings.update(rule.key, baseRevisionId, values);
    if (!updated) throw new ApiError(409, 'settings_changed');
    if (updated.revisionId !== baseRevisionId)
      audit(response, 'detection rule changed', {
        rule: rule.key,
        revisionId: updated.revisionId,
        enabled: String(updated.enabled),
      });
    response.json(described(rule, updated));
  });

  router.get('/honeypots', async (request, response) => {
    parse(emptyQuery, request.query);
    const registered = await operations.registered();
    // Events of a removed honeypot stay, so its name is still needed.
    response.json({
      items: await listHoneypots(assurance, registered, now()),
      removed: registered
        .filter(({ removedAt }) => removedAt !== null)
        .map(({ instanceId, name, honeypotType, removedAt }) => ({ instanceId, name, honeypotType, removedAt })),
    });
  });
  /** Both of these only record what is wanted. The runner on the Docker host carries it out, because the website has no access to Docker. */
  router.post('/honeypots', async (request, response) => {
    parse(emptyQuery, request.query);
    const { template, name } = parse(newHoneypotBody, request.body),
      operation = await operations.create(template, name);
    audit(response, 'honeypot creation requested', {
      operationId: operation.operationId,
      instanceId: operation.instanceId,
      template,
    });
    response.status(202).json(operation);
  });
  router.post('/honeypots/:id/operations', async (request, response) => {
    parse(emptyQuery, request.query);
    const { action } = parse(honeypotActionBody, request.body),
      operation = await operations.request(request.params.id, action);
    audit(response, `honeypot ${action} requested`, {
      operationId: operation.operationId,
      instanceId: operation.instanceId,
    });
    response.status(202).json(operation);
  });
  router.get('/honeypot-templates', async (request, response) => {
    parse(emptyQuery, request.query);
    response.json({
      items: TEMPLATES,
      limit: MAX_ADDED_HONEYPOTS,
      used: (await operations.registered()).filter(({ template, removedAt }) => template !== null && removedAt === null)
        .length,
    });
  });
  /** The latest requests for all honeypots, including one that is still being created. */
  router.get('/honeypot-operations', async (request, response) => {
    parse(emptyQuery, request.query);
    response.json({ items: await operations.list(MAX_OPERATIONS) });
  });
  router.get('/retention', async (request, response) => {
    parse(emptyQuery, request.query);
    response.json({
      current: await retention.current(),
      ...(await retention.preview()),
      lastRun: await retention.lastRun(),
    });
  });
  router.put('/retention', async (request, response) => {
    parse(emptyQuery, request.query);
    const { baseRevisionId, keepDays } = parse(retentionBody, request.body),
      updated = await retention.update(baseRevisionId, keepDays);
    if (!updated) throw new ApiError(409, 'settings_changed');
    if (updated.revisionId !== baseRevisionId)
      audit(response, 'automatic deletion changed', {
        revisionId: updated.revisionId,
        keepDays: String(updated.keepDays ?? 'forever'),
      });
    response.json(updated);
  });
  router.get('/honeypots/:id', async (request, response) => {
    parse(emptyQuery, request.query);
    response.json(
      found(
        (await listHoneypots(assurance, await operations.registered(), now())).find(
          (honeypot) => honeypot.instanceId === request.params.id,
        ) ?? null,
      ),
    );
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
    const results = await insights.checkResults(items.map(({ assessmentId }) => assessmentId));
    response.json({
      items: items.map((item) => ({ ...item, results: results[item.assessmentId] ?? {} })),
      nextBefore: items.length === limit ? items.at(-1)!.assessmentId : null,
    });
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
