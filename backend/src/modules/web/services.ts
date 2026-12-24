import type pg from 'pg';
import { AssessmentRequestRepository, AssuranceManagement } from '../assurance/management.js';
import { AssuranceRepository } from '../assurance/repository.js';
import { AlertRepository } from '../intelligence/alerts.js';
import { CorrelationRepository } from '../intelligence/correlation.js';
import { DetectionSettingsRepository } from '../intelligence/detection.js';
import { InsightsRepository } from '../intelligence/insights.js';
import { ReportRepository } from '../intelligence/report.js';
import { EventRepository } from '../intelligence/events.js';
import { IntelligenceRepository } from '../intelligence/repository.js';
import { HoneypotOperationRepository } from '../honeypots/operations.js';
import { RetentionRepository } from '../retention/repository.js';
import type { WebServices } from './routes.js';

/** For the connections of the web API. PostgreSQL's compilation of a statistics query takes seconds with half a CPU. Running it takes milliseconds. */
export const CONNECTION_SETTINGS = '-c jit=off';
export function createServices(pool: pg.Pool): WebServices {
  const events = new EventRepository(pool);
  return {
    events,
    insights: new InsightsRepository(pool),
    reports: new ReportRepository(pool),
    statistics: new IntelligenceRepository(pool),
    alerts: new AlertRepository(pool, events),
    correlation: new CorrelationRepository(pool),
    settings: new DetectionSettingsRepository(pool),
    assurance: new AssuranceManagement(new AssuranceRepository(pool), new AssessmentRequestRepository(pool)),
    operations: new HoneypotOperationRepository(pool),
    retention: new RetentionRepository(pool),
  };
}
