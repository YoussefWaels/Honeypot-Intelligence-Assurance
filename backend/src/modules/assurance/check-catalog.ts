/** What each check establishes, for reports. A check missing here is shown by its ID. */
const CATALOG: Readonly<Record<string, readonly [title: string, explanation: string]>> = {
  'health.honeypot-container': [
    'Honeypot container',
    'Is the honeypot running, without restarts or memory exhaustion?',
  ],
  'health.expected-services': [
    'Expected services',
    'Does every registered service respond and identify itself where possible?',
  ],
  'network.unexpected-services': ['Unexpected services', 'Do the other commonly used ports refuse connections?'],
  'network.published-ports': ['Published ports', "Is the honeypot kept off the host's network addresses?"],
  'network.isolation': [
    'Network isolation',
    "Is the honeypot on its own internal network, away from the platform's database and broker?",
  ],
  'configuration.privileges': [
    'Container privileges',
    'Does the honeypot run without root, extra capabilities or other host privileges?',
  ],
  'configuration.mounts': [
    'Container mounts',
    'Is the honeypot kept away from the Docker socket, secrets and sensitive host files?',
  ],
  'configuration.resource-limits': ['Resource limits', 'Are memory, CPU and process limits set?'],
  'configuration.source-identity': [
    'Source identity',
    'Does the backend accept events from this honeypot under the registered identity and type?',
  ],
  'pipeline.collector': [
    'Event collector',
    "Is this honeypot's collector running and connected to its log and the backend?",
  ],
  'pipeline.rabbitmq': ['Message broker', 'Is the event queue reachable and being consumed?'],
  'pipeline.postgresql': ['Database', 'Can the platform query its database?'],
  'pipeline.worker': ['Event worker', 'Are event processing and automatic analysis running, with nothing quarantined?'],
  'pipeline.event-collection': [
    'Test event collection',
    'Does a labelled test event travel from the honeypot to a correct normalized record?',
  ],
  'pipeline.collection-gaps': ['Collection gaps', "Is every event in the honeypot's recent log stored exactly once?"],
};
/** The checks of a full assessment. One that lacks any of them, such as one by an earlier version, is never shown as passed. */
export const EXPECTED_CHECKS: readonly string[] = Object.keys(CATALOG);
export const missingChecks = (checkIds: readonly string[]): string[] =>
  EXPECTED_CHECKS.filter((id) => !checkIds.includes(id));
export function describeCheck(checkId: string): { title: string; explanation: string } {
  const [title, explanation] = Object.hasOwn(CATALOG, checkId)
    ? CATALOG[checkId]!
    : [checkId, 'No description is available for this check.'];
  return { title, explanation };
}
