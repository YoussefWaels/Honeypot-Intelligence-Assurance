import type { Bucket } from '@/lib/time';

/** Responses of the web API, as described in docs/web-api.md. Fields marked captured hold untrusted text: show them only through <Captured>. */
export type CheckStatus = 'Passed' | 'Failed' | 'Warning' | 'Not Assessed';
export type StatusCounts = Record<CheckStatus, number>;
export interface Session {
  user: { username: string; role: string };
  csrfToken: string;
  expiresAt: string;
  idleExpiresAt: string;
}

export interface AssessmentSummary {
  assessmentId: string;
  startedAt: string;
  completedAt: string | null;
  state: 'running' | 'completed' | 'interrupted';
  /** Null unless completed. */
  overallResult: CheckStatus | null;
  counts: StatusCounts;
}
/** `results` has the status of each check, by its ID. */
export interface PastAssessment extends AssessmentSummary {
  results: Record<string, CheckStatus>;
}
/** Pending until the assessment runner takes it, then the state of its assessment. */
export interface AssessmentRequest {
  requestId: string;
  instanceId: string;
  requestedAt: string;
  expiresAt: string;
  state: 'pending' | 'expired' | AssessmentSummary['state'];
  assessmentId: string | null;
  startedAt: string | null;
  completedAt: string | null;
  overallResult: CheckStatus | null;
}
export interface HoneypotStatus {
  instanceId: string;
  name: string;
  honeypotType: string;
  status: 'available' | 'unavailable' | 'unknown' | 'stopped';
  /** `operation` means that it follows from a start or stop after the latest assessment. */
  statusReason: 'assessed' | 'not_assessed' | 'outdated' | 'never_assessed' | 'operation';
  statusAsOf: string | null;
  latestAssessment: AssessmentSummary | null;
}
export interface Honeypot extends HoneypotStatus {
  managementMode: 'managed' | 'external';
  sourceId: string;
  connection: { host: string; network: string | null };
  expectedServices: Array<{ name: string; protocol: string; port: number }>;
  /** Null for the laboratory honeypots, which were not created here. */
  template: string | null;
  /** The last one requested, in any state. */ operation: HoneypotOperation | null;
}
/** Its events stay, so its name is still needed. */
export interface RemovedHoneypot {
  instanceId: string;
  name: string;
  honeypotType: string;
  removedAt: string;
}
export interface HoneypotList {
  items: Honeypot[];
  removed: RemovedHoneypot[];
}
export type HoneypotAction = 'start' | 'stop' | 'restart' | 'remove';
/** Pending until the runner takes it. The reason is a fixed code, and null unless it failed. */
export interface HoneypotOperation {
  operationId: string;
  instanceId: string;
  action: 'create' | HoneypotAction;
  template: string | null;
  name: string | null;
  requestedAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  state: 'pending' | 'running' | 'succeeded' | 'failed' | 'expired';
  reason: string | null;
}
export interface HoneypotTemplates {
  items: Array<{
    key: string;
    title: string;
    description: string;
    honeypotType: string;
    services: Honeypot['expectedServices'];
  }>;
  /** How many can be added, and how many are. */ limit: number;
  used: number;
}
export interface RetentionSetting {
  revisionId: string;
  /** Null keeps events forever. */ keepDays: number | null;
  createdAt: string;
}
/** `options` has how many events each setting would delete now. */
export interface Retention {
  current: RetentionSetting;
  stored: number;
  /** Those that support an alert. */ protected: number;
  options: Array<{ keepDays: number; events: number }>;
  lastRun: { keepDays: number; startedAt: string; finishedAt: string; deleted: number } | null;
}
export interface Check {
  checkId: string;
  category: string;
  status: CheckStatus;
  title: string;
  explanation: string;
  startedAt: string;
  endedAt: string;
  findings: string[];
  evidence: Record<string, string | number | boolean | null | string[]>;
  recommendation: string | null;
}
export interface Report extends AssessmentSummary {
  instanceId: string;
  instance: { instanceId: string; name: string; honeypotType: string };
  notAssessed: string[];
  notes: string[];
  checks: Check[];
}
export type CheckChange =
  'unchanged' | 'improved' | 'worsened' | 'now assessed' | 'no longer assessed' | 'only in earlier' | 'only in later';
export interface CheckComparison {
  checkId: string;
  title: string;
  change: CheckChange;
  findingsChanged: boolean;
  earlier: Check | null;
  later: Check | null;
}
export interface Comparison {
  instanceId: string;
  earlier: AssessmentSummary;
  later: AssessmentSummary;
  checks: CheckComparison[];
}

export interface EventSummary {
  eventId: string;
  time: string;
  receivedAt: string;
  instanceId: string;
  honeypotType: string;
  /** Captured. */ eventType: string | null;
  category: string;
  /** Captured. */ service: string | null;
  sourceIp: string | null;
  sourcePort: number | null;
  destinationPort: number | null;
  /** Captured. */ sessionId: string | null;
  /** Captured. */ message: string | null;
  testActivity: boolean;
}
export interface EventDetails extends EventSummary {
  occurredAt: string | null;
  /** Captured. */ originalTimestamp: string | null;
  destinationIp: string | null;
  /** Captured. */ attributes: unknown;
  alerts: Alert[];
}
export interface RawEvent {
  eventId: string;
  receivedAt: string;
  /** Captured and unmasked. */ rawEvent: string;
}
export interface EventPage extends Page<EventSummary> {
  total: number;
  /** The real total is higher. */ totalIsMinimum: boolean;
}
/** Event types and services are captured. */
export interface EventFilters {
  instances: string[];
  eventTypes: string[];
  services: string[];
}
export interface Count {
  value: string | null;
  count: number;
}
/** The events of an alert. For rules that count failed logins also those after the ones that raised it. The offsets are milliseconds after the first; not all are given for a long burst. */
export interface Burst {
  count: number;
  countIsMinimum: boolean;
  lastAt: string;
  offsetsMs: number[];
}
/** The password is always masked. Both are captured. */
export interface Evidence extends EventSummary {
  username: string | null;
  password: string | null;
}
export type RuleKind = 'count' | 'distinct' | 'sequence';
/** `unit` names one thing that the rule counts, `units` several. */
export interface RuleText {
  kind: RuleKind;
  unit: string;
  units: string;
}
export interface Alert {
  alertId: string;
  severity: string;
  detectedAt: string;
  observedFrom: string;
  observedTo: string;
  instanceId: string;
  honeypotType: string;
  sourceIp: string;
  description: string;
  includesTestActivity: boolean;
  matches: Burst;
  rule: {
    key: string;
    title: string;
    category: string;
    revisionId: string;
    threshold: number;
    windowSeconds: number;
  } & RuleText;
}
export interface AlertDetails extends Omit<Alert, 'rule'> {
  rule: Alert['rule'] & { explanation: string; meaning: string };
  evidence: Evidence[];
}
export interface AlertPage extends Page<Alert> {
  total: number;
}
/** Events from one source IP on at least two honeypots, close together in time. */
export interface Correlation {
  from: string;
  to: string;
  eventCount: number;
  instances: Array<{ instanceId: string; honeypotType: string }>;
  evidenceTruncated: boolean;
  evidence: Array<{
    publicationId: string;
    time: string;
    instanceId: string;
    category: string;
    /** Captured. */ protocol: string | null;
  }>;
}
export interface Correlations {
  from: string;
  to: string;
  total: number;
  items: Correlation[];
}
export interface RuleRevision {
  revisionId: string;
  enabled: boolean;
  threshold: number;
  windowSeconds: number;
  createdAt: string;
}
/** `alerts` is how many it raised so far, without test activity. */
export interface DetectionRule extends RuleRevision, RuleText {
  key: string;
  title: string;
  category: string;
  severity: string;
  acrossHoneypots: boolean;
  explanation: string;
  meaning: string;
  alerts: number;
  limits: Record<'threshold' | 'windowSeconds', [number, number]>;
  defaults: Pick<RuleRevision, 'enabled' | 'threshold' | 'windowSeconds'>;
}
export interface Page<T> {
  items: T[];
  nextCursor: string | null;
  includesTestActivity: boolean;
}
export interface Totals {
  events: number;
  uniqueSourceIps: number;
  failedLogins: number;
  alerts: number;
}
/** Today and the six days before it. A day is available if anything was delivered on it. */
export interface Week {
  from: string;
  hours: Bucket[];
  days: Array<{ start: string; available: boolean } & Totals>;
  totals: Totals;
  /** Null if the week before is not complete. */ previous: Totals | null;
  instances: Array<{
    instanceId: string;
    events: number;
    uniqueSourceIps: number;
    alerts: number;
    days: Array<{ start: string; count: number; available: boolean }>;
    services: Count[];
  }>;
}
export interface EventActivity {
  from: string | null;
  to: string | null;
  bucket: 'hour' | 'day';
  points: Bucket[];
  /** Events in the same period without the other filters. */ of: number;
  ofIsMinimum: boolean;
}
/** What one source IP did. Services and event types are the most frequent ones, and captured. */
export interface SourceActivity {
  events: number;
  failedLogins: number;
  firstAt: string | null;
  lastAt: string | null;
  services: Count[];
  instances: Array<{ value: string; honeypotType: string; count: number }>;
  eventTypes: Count[];
}
export interface ActivityReport {
  generatedAt: string;
  from: string;
  to: string;
  includesTestActivity: boolean;
  totals: Totals;
  eventTypes: Count[];
  eventTypesTruncated: boolean;
  servicesTruncated: boolean;
  services: Array<{ instanceId: string; service: string | null; count: number }>;
  alertLimit: number;
  alerts: Array<
    Pick<
      Alert,
      | 'alertId'
      | 'severity'
      | 'detectedAt'
      | 'instanceId'
      | 'honeypotType'
      | 'sourceIp'
      | 'includesTestActivity'
      | 'rule'
      | 'matches'
    >
  >;
  alertsByRule: Array<{ key: string; title: string; severity: string; count: number }>;
  /** When the report was created. */ rules: Array<RuleRevision & { key: string; title: string }>;
  assurance: Array<{
    instanceId: string;
    name: string;
    honeypotType: string;
    assessment:
      | (Pick<Report, 'assessmentId' | 'completedAt' | 'overallResult' | 'counts'> & {
          findings: Array<Pick<Check, 'checkId' | 'title' | 'status' | 'findings' | 'recommendation'>>;
        })
      | null;
  }>;
}
export interface Overview {
  from: string | null;
  to: string | null;
  includesTestActivity: boolean;
  totals: Totals & { honeypots: number };
  /** Zero means that collection was working. A period without a point has no record. */
  activity: { bucket: 'hour' | 'day'; points: Bucket[] };
  breakdown: Record<'instances' | 'categories' | 'services' | 'eventTypes' | 'sources', Count[]>;
  recentAlerts: Alert[];
  honeypots: HoneypotStatus[];
}
