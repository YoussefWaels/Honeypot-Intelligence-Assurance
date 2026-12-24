import type { Alert, RuleText } from '@/api/types';
import { formatWindow, units } from './time';

type Needs = RuleText & { threshold: number; windowSeconds: number };
const phrase = (
  { kind, unit, units: several, threshold, windowSeconds }: Needs,
  window: (seconds: number) => string,
): string =>
  kind === 'sequence'
    ? `an accepted login after ${threshold} or more ${several} within ${window(windowSeconds)}`
    : kind === 'distinct'
      ? `${threshold} different ${several} within ${window(windowSeconds)}`
      : threshold === 1
        ? `1 ${unit}`
        : `${threshold} ${several} within ${window(windowSeconds)}`;
/** What raises an alert, such as "5 failed logins within 60 seconds (1 minute)". */
export const condition = (rule: Needs): string => phrase(rule, formatWindow);
export const shortCondition = (rule: Needs): string => phrase(rule, (seconds) => units(seconds, 'second'));
/** These alerts count every later failed login too. For other rules only the events that raised the alert are counted. */
export const countsLogins = ({ kind, unit }: RuleText): boolean => kind === 'count' && unit === 'failed login';
export const scope = (rule: { acrossHoneypots?: boolean }): string =>
  rule.acrossHoneypots ? 'from one source IP, on all honeypots together' : 'from one source IP, on one honeypot';

/** From the first to the last event of the alert. */
export const burstLength = ({ observedFrom, matches }: Pick<Alert, 'observedFrom' | 'matches'>): number =>
  Math.max(0, Date.parse(matches.lastAt) - Date.parse(observedFrom));
/** What the alert consists of, such as "6 failed logins" or "10 different user names". */
export function counted({ matches: { count, countIsMinimum }, rule }: Pick<Alert, 'matches' | 'rule'>): string {
  if (countsLogins(rule)) return `${countIsMinimum ? 'at least ' : ''}${count.toLocaleString()} failed logins`;
  if (rule.kind === 'sequence') return `an accepted login after ${rule.threshold} or more ${rule.units}`;
  return `${count.toLocaleString()} ${rule.kind === 'distinct' ? 'different ' : ''}${count === 1 ? rule.unit : rule.units}`;
}
export const capital = (text: string): string => text.charAt(0).toUpperCase() + text.slice(1);
