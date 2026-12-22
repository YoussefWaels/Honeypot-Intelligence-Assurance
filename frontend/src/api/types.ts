/** Responses of the web API, as described in docs/web-api.md. Fields marked captured hold untrusted text: show them only through <Captured>. */
export type CheckStatus = 'Passed' | 'Failed' | 'Warning' | 'Not Assessed';
export type StatusCounts = Record<CheckStatus, number>;
export interface Session { user: { username: string; role: string }; csrfToken: string; expiresAt: string; idleExpiresAt: string }

export interface AssessmentSummary {
  assessmentId: string; startedAt: string; completedAt: string | null; state: 'running' | 'completed' | 'interrupted';
  /** Null unless completed. */
  overallResult: CheckStatus | null; counts: StatusCounts;
}
export interface HoneypotStatus {
  instanceId: string; name: string; honeypotType: string;
  status: 'available' | 'unavailable' | 'unknown'; statusReason: 'assessed' | 'not_assessed' | 'outdated' | 'never_assessed';
  statusAsOf: string | null; latestAssessment: AssessmentSummary | null;
}
export interface Honeypot extends HoneypotStatus {
  managementMode: 'managed' | 'external'; sourceId: string; connection: { host: string; network: string | null };
  expectedServices: Array<{ name: string; protocol: string; port: number }>;
}
export interface Check {
  checkId: string; category: string; status: CheckStatus; title: string; explanation: string; startedAt: string; endedAt: string;
  findings: string[]; evidence: Record<string, string | number | boolean | null | string[]>; recommendation: string | null;
}
export interface Report extends AssessmentSummary { instanceId: string; notAssessed: string[]; notes: string[]; checks: Check[] }

export interface EventSummary {
  eventId: string; time: string; receivedAt: string; instanceId: string; honeypotType: string;
  /** Captured. */ eventType: string | null; category: string; /** Captured. */ service: string | null;
  sourceIp: string | null; sourcePort: number | null; destinationPort: number | null;
  /** Captured. */ sessionId: string | null; /** Captured. */ message: string | null; testActivity: boolean;
}
export interface EventDetails extends EventSummary { occurredAt: string | null; /** Captured. */ originalTimestamp: string | null; destinationIp: string | null; /** Captured. */ attributes: unknown; alerts: Alert[] }
export interface RawEvent { eventId: string; receivedAt: string; /** Captured and unmasked. */ rawEvent: string }
export interface EventPage extends Page<EventSummary> { total: number; /** The real total is higher. */ totalIsMinimum: boolean }
/** Event types and services are captured. */
export interface EventFilters { instances: string[]; eventTypes: string[]; services: string[] }
export interface Count { value: string | null; count: number }
export interface Alert {
  alertId: string; severity: string; detectedAt: string; observedFrom: string; observedTo: string; instanceId: string; honeypotType: string; sourceIp: string;
  description: string; includesTestActivity: boolean; rule: { key: string; title: string; revisionId: string; threshold: number; windowSeconds: number };
}
export interface Page<T> { items: T[]; nextCursor: string | null; includesTestActivity: boolean }
export interface Overview {
  from: string | null; to: string | null; includesTestActivity: boolean;
  totals: { events: number; uniqueSourceIps: number; honeypots: number; alerts: number };
  /** Zero means that collection was working. A period without a point has no record. */
  activity: { bucket: 'hour' | 'day'; points: Array<{ start: string; count: number }> };
  breakdown: Record<'instances' | 'categories' | 'services' | 'eventTypes', Count[]>;
  recentAlerts: Alert[]; honeypots: HoneypotStatus[];
}
