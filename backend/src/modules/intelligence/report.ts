import type pg from 'pg';
import { createReport, type AssessmentReport } from '../assurance/management.js';
import { AssuranceRepository } from '../assurance/repository.js';
import { AlertRepository, burstOf, type AlertSummary, type Burst } from './alerts.js';
import { currentRules, type CurrentRule } from './detection.js';
import { ruleByKey } from './rules.js';
import { EventRepository } from './events.js';
import { InsightsRepository, type Count, type Totals } from './insights.js';
import { IntelligenceRepository } from './repository.js';

export const MAX_REPORT_ALERTS = 100;
const MAX_TYPES = 50,
  MAX_SERVICES = 50;
export interface ActivityReport {
  from: string;
  to: string;
  includesTestActivity: boolean;
  totals: Totals;
  /** The most frequent ones. `Truncated` is true when there are more than the list holds. */
  eventTypes: Count[];
  eventTypesTruncated: boolean;
  servicesTruncated: boolean;
  services: Array<{ instanceId: string; service: string | null; count: number }>;
  /** Latest first, at most MAX_REPORT_ALERTS. `totals.alerts` counts all of them. */
  alerts: Array<
    Pick<
      AlertSummary,
      | 'alertId'
      | 'severity'
      | 'detectedAt'
      | 'instanceId'
      | 'honeypotType'
      | 'sourceIp'
      | 'includesTestActivity'
      | 'rule'
    > & { matches: Burst }
  >;
  /** How many alerts each rule raised in the period, most first. Unlike `alerts`, it leaves nothing out. */
  alertsByRule: Array<{ key: string; title: string; severity: string; count: number }>;
  /** The settings when the report was created. */
  rules: Array<CurrentRule & { title: string }>;
  /** The latest assessment that was completed inside the period, or null. */
  assurance: Array<{
    instanceId: string;
    name: string;
    honeypotType: string;
    assessment:
      | (Pick<AssessmentReport, 'assessmentId' | 'completedAt' | 'overallResult' | 'counts'> & {
          findings: Array<
            Pick<AssessmentReport['checks'][number], 'checkId' | 'title' | 'status' | 'findings' | 'recommendation'>
          >;
        })
      | null;
  }>;
}

export class ReportRepository {
  constructor(private readonly pool: Pick<pg.Pool, 'connect'>) {}
  /** Every part is read from one snapshot, so the totals agree with each other. Captured text other than event types and services is not read. */
  async create({
    from,
    to,
    includeTestActivity,
  }: {
    from: string;
    to: string;
    includeTestActivity: boolean;
  }): Promise<ActivityReport> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
      const filter = { scope: includeTestActivity ? ('all' as const) : ('exclude-known-test' as const), from, to },
        period = { from, to, includeTestActivity };
      const statistics = await new IntelligenceRepository(client).statistics(filter),
        highlights = await new InsightsRepository(client).highlights(filter);
      const alerts = new AlertRepository(client, new EventRepository(client)),
        { items } = await alerts.list(period, MAX_REPORT_ALERTS),
        bursts = await alerts.bursts(items.map(({ alertId }) => alertId));
      const assessments = new AssuranceRepository(client),
        assurance: ActivityReport['assurance'] = [];
      for (const instance of await assessments.list()) {
        const { rows } = await client.query(
          `SELECT assessment_id::text AS id FROM hia.assessments WHERE instance_id = $1 AND state = 'completed' AND completed_at >= $2::timestamptz AND completed_at < $3::timestamptz
          ORDER BY completed_at DESC, assessment_id DESC LIMIT 1`,
          [instance.instanceId, from, to],
        );
        const found = rows[0] ? await assessments.get(rows[0].id as string) : null,
          report = found && createReport(found, instance);
        assurance.push({
          instanceId: instance.instanceId,
          name: instance.name,
          honeypotType: instance.honeypotType,
          assessment: report && {
            assessmentId: report.assessmentId,
            completedAt: report.completedAt,
            overallResult: report.overallResult,
            counts: report.counts,
            findings: report.checks
              .filter(({ status }) => status !== 'Passed')
              .map(({ checkId, title, status, findings, recommendation }) => ({
                checkId,
                title,
                status,
                findings,
                recommendation,
              })),
          },
        });
      }
      const eventTypes = statistics.breakdown
        .filter(({ kind }) => kind === 'eventTypes')
        .map(({ value, count }) => ({ value, count: Number(count) }))
        .sort((a, b) => b.count - a.count);
      const result: ActivityReport = {
        from,
        to,
        includesTestActivity: includeTestActivity,
        totals: {
          events: Number(statistics.total),
          uniqueSourceIps: Number(statistics.uniqueSourceIps),
          failedLogins: highlights.failedLogins,
          alerts: await alerts.count(period),
        },
        eventTypes: eventTypes.slice(0, MAX_TYPES),
        eventTypesTruncated: eventTypes.length > MAX_TYPES,
        services: highlights.services.slice(0, MAX_SERVICES),
        servicesTruncated: highlights.services.length > MAX_SERVICES,
        assurance,
        rules: (await currentRules(client)).map((rule) => ({ ...rule, title: ruleByKey(rule.key)!.title })),
        alertsByRule: await alerts.byRule(period),
        alerts: items.map((alert) => {
          const { alertId, severity, detectedAt, instanceId, honeypotType, sourceIp, includesTestActivity, rule } =
            alert;
          return {
            alertId,
            severity,
            detectedAt,
            instanceId,
            honeypotType,
            sourceIp,
            includesTestActivity,
            rule,
            matches: burstOf(alert, bursts),
          };
        }),
      };
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }
}
