import type { Check, CheckStatus } from '@/api/types';

/** The checks of a full assessment, in the order of the honeycomb's columns. The names are used only for a check that an assessment does not have. */
const AREAS: ReadonlyArray<readonly [area: string, checks: Readonly<Record<string, string>>]> = [
  ['Health', { 'health.honeypot-container': 'Honeypot container', 'health.expected-services': 'Expected services' }],
  [
    'Network',
    {
      'network.unexpected-services': 'Unexpected services',
      'network.published-ports': 'Published ports',
      'network.isolation': 'Network isolation',
    },
  ],
  [
    'Configuration',
    {
      'configuration.privileges': 'Container privileges',
      'configuration.mounts': 'Container mounts',
      'configuration.resource-limits': 'Resource limits',
      'configuration.source-identity': 'Source identity',
    },
  ],
  [
    'Pipeline',
    {
      'pipeline.collector': 'Event collector',
      'pipeline.rabbitmq': 'Message broker',
      'pipeline.postgresql': 'Database',
      'pipeline.worker': 'Event worker',
    },
  ],
  [
    'Event collection',
    { 'pipeline.event-collection': 'Test event collection', 'pipeline.collection-gaps': 'Collection gaps' },
  ],
];
export const CELLS = 15;
export const AREA_NAMES = AREAS.map(([area]) => area);
const KNOWN = AREAS.flatMap(([area, checks]) =>
  Object.entries(checks).map(([checkId, title]) => ({ area, checkId, title })),
);
const BY_CATEGORY: Readonly<Record<string, string>> = {
  health: 'Health',
  network: 'Network',
  configuration: 'Configuration',
  pipeline: 'Pipeline',
};

export interface CheckCell {
  area: string;
  checkId: string;
  title: string;
  status: CheckStatus;
  /** Null if the assessment has no such check. */ check: Check | null;
}
/** In area order. A check that is missing from the assessment counts as not assessed, never as passed. */
export function arrangeChecks(checks: readonly Check[]): CheckCell[] {
  const cells: CheckCell[] = KNOWN.map(({ area, checkId, title }) => {
    const check = checks.find((one) => one.checkId === checkId) ?? null;
    return { area, checkId, title: check?.title ?? title, status: check?.status ?? 'Not Assessed', check };
  });
  for (const check of checks)
    if (!KNOWN.some(({ checkId }) => checkId === check.checkId))
      cells.push({
        area: BY_CATEGORY[check.category] ?? check.category,
        checkId: check.checkId,
        title: check.title,
        status: check.status,
        check,
      });
  // Another version's checks take the places of those it does not have.
  while (cells.length > CELLS) {
    const spare = cells.findLastIndex(({ check }) => check === null);
    if (spare < 0) break;
    cells.splice(spare, 1);
  }
  const rank = ({ area }: CheckCell): number => {
    const at = AREA_NAMES.indexOf(area);
    return at < 0 ? AREA_NAMES.length : at;
  };
  return cells.sort((a, b) => rank(a) - rank(b));
}
/** From the statuses alone, as the history has them. */
export const arrangeResults = (results: Readonly<Record<string, CheckStatus>>): CheckStatus[] =>
  arrangeChecks(
    Object.entries(results).map(
      ([checkId, status]) => ({ checkId, status, category: checkId.split('.')[0]!, title: checkId }) as Check,
    ),
  ).map(({ status }) => status);
/** The honeycomb's column that a check belongs to. */
export const areaOf = ({ checkId, category }: Pick<Check, 'checkId' | 'category'>): string =>
  KNOWN.find((known) => known.checkId === checkId)?.area ?? BY_CATEGORY[category] ?? category;
