import type {
  ActivityReport,
  AlertDetails,
  AlertPage,
  AssessmentRequest,
  Comparison,
  Correlations,
  DetectionRule,
  EventActivity,
  EventDetails,
  EventFilters,
  EventPage,
  Honeypot,
  HoneypotAction,
  HoneypotList,
  HoneypotOperation,
  HoneypotTemplates,
  Overview,
  PastAssessment,
  RawEvent,
  Report,
  Retention,
  RetentionSetting,
  RuleRevision,
  Session,
  SourceActivity,
  Week,
} from './types';

/** `code` is the API's fixed error code, or `unreachable` if there was no usable answer. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly retryAfterSeconds: number | null = null,
  ) {
    super(code);
  }
}
export type Query = Record<string, string | number | boolean | undefined>;

const TIMEOUT_MS = 30_000,
  FILE_TIMEOUT_MS = 180_000;
const id = encodeURIComponent;

/** Holds the CSRF token in memory only. The session token is in an HttpOnly cookie that scripts cannot read. */
export class ApiClient {
  private csrfToken = '';
  /** Called when the server no longer accepts the session. */
  onSessionEnd: () => void = () => {};
  /** Called after every answer to a signed-in request, because each one extends the session. */
  onActivity: () => void = () => {};

  private async send(
    method: string,
    path: string,
    body?: object,
    background = false,
    timeout = TIMEOUT_MS,
  ): Promise<Response> {
    let response: Response;
    try {
      response = await fetch(`/api/v1${path}`, {
        method,
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'error',
        signal: AbortSignal.timeout(timeout),
        headers: {
          Accept: 'application/json',
          ...(background && { 'X-Background': '1' }),
          ...(body && { 'Content-Type': 'application/json' }),
          ...(method !== 'GET' && this.csrfToken && { 'X-CSRF-Token': this.csrfToken }),
        },
        ...(body && { body: JSON.stringify(body) }),
      });
    } catch {
      throw new ApiError(0, 'unreachable');
    }
    if (response.ok) return response;
    const answer = (await response.json().catch(() => null)) as { error?: unknown } | null;
    const wait = Number(response.headers.get('Retry-After'));
    throw new ApiError(
      response.status,
      typeof answer?.error === 'string' ? answer.error : 'unreachable',
      wait > 0 ? wait : null,
    );
  }
  private async request<T>(method: string, path: string, body?: object, background = false, file = false): Promise<T> {
    const token = this.csrfToken;
    try {
      const response = await this.send(method, path, body, background, file ? FILE_TIMEOUT_MS : undefined).catch(
        async (error: unknown) => {
          // Another tab signed in again, which replaced the session and its token.
          if (!(error instanceof ApiError) || error.code !== 'invalid_csrf_token') throw error;
          await this.session();
          return this.send(method, path, body, false, file ? FILE_TIMEOUT_MS : undefined);
        },
      );
      if (!background) this.onActivity();
      return (
        response.status === 204
          ? undefined
          : await (file ? response.blob() : response.json()).catch(() => {
              throw new ApiError(0, 'unreachable');
            })
      ) as T;
    } catch (error) {
      // A late answer for an earlier session says nothing about the current one.
      if (error instanceof ApiError && error.code === 'unauthenticated' && token === this.csrfToken) {
        this.csrfToken = '';
        this.onSessionEnd();
      }
      throw error;
    }
  }
  /** Background requests are those that a page makes by itself. They do not extend the session. */
  private get<T>(path: string, query: Query = {}, background = false): Promise<T> {
    const parameters = new URLSearchParams(
      Object.entries(query).flatMap(([key, value]) =>
        value === undefined || value === '' ? [] : [[key, String(value)]],
      ),
    );
    return this.request('GET', parameters.size ? `${path}?${parameters}` : path, undefined, background);
  }

  async signIn(username: string, password: string): Promise<Session> {
    const session = (await (await this.send('POST', '/auth/sign-in', { username, password })).json()) as Session;
    this.csrfToken = session.csrfToken;
    return session;
  }
  /** Null when signed out. */
  async session(): Promise<Session | null> {
    try {
      const session = (await (await this.send('GET', '/auth/session')).json()) as Session;
      this.csrfToken = session.csrfToken;
      return session;
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return null;
      throw error;
    }
  }
  async signOut(): Promise<void> {
    await this.request('POST', '/auth/sign-out');
    this.csrfToken = '';
  }

  overview(query: Query): Promise<Overview> {
    return this.get('/overview', query);
  }
  week(query: Query): Promise<Week> {
    return this.get('/overview/week', query);
  }
  events(query: Query): Promise<EventPage> {
    return this.get('/events', query);
  }
  event(eventId: string): Promise<EventDetails> {
    return this.get(`/events/${id(eventId)}`);
  }
  eventActivity(query: Query): Promise<EventActivity> {
    return this.get('/events/activity', query);
  }
  /** Every matching event as a CSV file. The filters are sent in the body, so they stay out of addresses. */
  exportEvents(filters: Query): Promise<Blob> {
    const list = ['sourceIp', 'instanceId', 'eventType', 'service'];
    return this.request(
      'POST',
      '/events/export',
      Object.fromEntries(
        Object.entries(filters).flatMap(([key, value]) =>
          value === undefined || value === '' ? [] : [[key, list.includes(key) ? [value] : value]],
        ),
      ),
      false,
      true,
    );
  }
  activityReport(query: Query): Promise<ActivityReport> {
    return this.get('/report', query);
  }
  eventFilters(): Promise<EventFilters> {
    return this.get('/event-filters');
  }
  /** The server logs each call. */
  rawEvent(eventId: string): Promise<RawEvent> {
    return this.get(`/events/${id(eventId)}/raw`);
  }
  alert(alertId: string): Promise<AlertDetails> {
    return this.get(`/alerts/${id(alertId)}`);
  }
  alertSource(alertId: string): Promise<SourceActivity> {
    return this.get(`/alerts/${id(alertId)}/source`);
  }
  sourceActivity(query: Query): Promise<SourceActivity> {
    return this.get('/source-activity', query);
  }
  correlations(alertId: string, query: Query): Promise<Correlations> {
    return this.get(`/alerts/${id(alertId)}/correlations`, query);
  }
  alerts(query: Query): Promise<AlertPage> {
    return this.get('/alerts', query);
  }
  detectionRules(): Promise<{ items: DetectionRule[] }> {
    return this.get('/detection-rules');
  }
  ruleHistory(key: string): Promise<{ items: RuleRevision[]; truncated: boolean }> {
    return this.get(`/detection-rules/${id(key)}/revisions`);
  }
  /** Refused with `settings_changed` if `baseRevisionId` is no longer in use. */
  saveRule(
    key: string,
    settings: Pick<RuleRevision, 'enabled' | 'threshold' | 'windowSeconds'> & { baseRevisionId: string },
  ): Promise<Omit<DetectionRule, 'alerts'>> {
    return this.request('PUT', `/detection-rules/${id(key)}`, settings);
  }

  honeypots(background = false): Promise<HoneypotList> {
    return this.get('/honeypots', {}, background);
  }
  honeypot(instanceId: string, background = false): Promise<Honeypot> {
    return this.get(`/honeypots/${id(instanceId)}`, {}, background);
  }
  honeypotTemplates(): Promise<HoneypotTemplates> {
    return this.get('/honeypot-templates');
  }
  /** The latest for all honeypots, including one that is still being created. */
  honeypotOperations(): Promise<{ items: HoneypotOperation[] }> {
    return this.get('/honeypot-operations', {}, true);
  }
  /** These two record what is wanted. The runner on the Docker host carries it out. */
  createHoneypot(template: string, name: string): Promise<HoneypotOperation> {
    return this.request('POST', '/honeypots', { template, name });
  }
  requestOperation(instanceId: string, action: HoneypotAction): Promise<HoneypotOperation> {
    return this.request('POST', `/honeypots/${id(instanceId)}/operations`, { action });
  }
  latestReport(instanceId: string, background = false): Promise<{ report: Report | null }> {
    return this.get(`/honeypots/${id(instanceId)}/assessments/latest`, {}, background);
  }
  assessments(
    instanceId: string,
    query: Query,
    background = false,
  ): Promise<{ items: PastAssessment[]; nextBefore: string | null }> {
    return this.get(`/honeypots/${id(instanceId)}/assessments`, query, background);
  }
  report(assessmentId: string): Promise<Report> {
    return this.get(`/assessments/${id(assessmentId)}`);
  }
  comparison(first: string, second: string): Promise<Comparison> {
    return this.get('/assessments/comparison', { first, second });
  }
  /** Records that an assessment is wanted. It does not start one. */
  requestAssessment(instanceId: string): Promise<AssessmentRequest> {
    return this.request('POST', `/honeypots/${id(instanceId)}/assessment-requests`);
  }
  latestRequest(instanceId: string): Promise<{ request: AssessmentRequest | null }> {
    return this.get(`/honeypots/${id(instanceId)}/assessment-requests/latest`, {}, true);
  }

  retention(): Promise<Retention> {
    return this.get('/retention');
  }
  /** Refused with `settings_changed` if `baseRevisionId` is no longer in use. */
  saveRetention(baseRevisionId: string, keepDays: number | null): Promise<RetentionSetting> {
    return this.request('PUT', '/retention', { baseRevisionId, keepDays });
  }
}
export const api = new ApiClient();

const MESSAGES: Readonly<Record<string, string>> = {
  unreachable: 'The server did not answer. Check that the web API is running, then try again.',
  not_found: 'This item does not exist.',
  invalid_request: 'The filters are not valid. Check them and try again.',
  assessment_conflict: 'These assessments cannot be compared, because at least one is not complete.',
  invalid_csrf_token: 'Your sign-in has changed. Reload the page and try again.',
  selection_too_large: 'Too many events match. Narrow the filters.',
  export_too_large: 'More than 10,000 events match. Narrow the filters, then try again.',
  nothing_to_export: 'No event matches any more.',
  export_in_progress: 'Another export is running. Wait until it is finished, then try again.',
  operation_in_progress: 'Another change to this honeypot is not finished yet. Wait for it, then try again.',
  honeypot_limit_reached: 'No more honeypots can be added. Remove one of the added ones first.',
  name_in_use: 'Another honeypot already has this name.',
  forbidden: 'Your account is not allowed to see this.',
};
export const errorMessage = (error: unknown): string =>
  MESSAGES[error instanceof ApiError ? error.code : ''] ?? 'The server could not complete the request. Try again.';
