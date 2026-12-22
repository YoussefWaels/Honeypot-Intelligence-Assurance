import { CircleCheck, CircleDashed, CircleX, TriangleAlert, type LucideIcon } from 'lucide-react';
import type { ReactNode } from 'react';
import type { AssessmentSummary, CheckStatus, HoneypotStatus } from '@/api/types';
import { cn } from '@/lib/utils';

export type Tone = 'success' | 'warning' | 'danger' | 'unknown';
export interface Status { tone: Tone; label: string; detail?: string }
// Each tone has its own icon and outline as well as its own colour.
const TONES: Readonly<Record<Tone, { icon: LucideIcon; badge: string; dot: string }>> = {
  success: { icon: CircleCheck, badge: 'border-success/50 text-success', dot: 'bg-success' },
  warning: { icon: TriangleAlert, badge: 'border-warning/50 text-warning', dot: 'bg-warning' },
  danger: { icon: CircleX, badge: 'border-danger/50 text-danger', dot: 'bg-danger' },
  unknown: { icon: CircleDashed, badge: 'border-dashed border-muted-foreground text-subtle', dot: 'border-2 border-muted-foreground' },
};
export function StatusBadge({ tone, label }: Status): ReactNode {
  const { icon: Icon, badge } = TONES[tone];
  return <span data-tone={tone} className={cn('inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-xs font-medium', badge)}><Icon className="size-3.5" aria-hidden />{label}</span>;
}
/** Always shown beside its text. */
export function StatusDot({ tone }: { tone: Tone | 'none' }): ReactNode { return <span aria-hidden data-tone={tone} className={cn('size-2.5 shrink-0 rounded-full', tone === 'none' ? 'bg-border' : TONES[tone].dot)} />; }

const CHECK_TONES: Readonly<Record<CheckStatus, Tone>> = { Passed: 'success', Warning: 'warning', Failed: 'danger', 'Not Assessed': 'unknown' };
/** Anything unexpected is shown as unknown, never as a success. */
export const checkStatus = (status: CheckStatus): Status => ({ tone: CHECK_TONES[status] ?? 'unknown', label: String(status) });

export function assessmentStatus({ state, overallResult }: AssessmentSummary): Status {
  if (state === 'completed' && overallResult) return checkStatus(overallResult);
  return { tone: 'unknown', label: state === 'running' ? 'Running' : state === 'interrupted' ? 'Interrupted' : 'Unknown' };
}
/** Healthy means: assessed in the last 24 hours, available, and every check passed. */
export function honeypotHealth({ status, statusReason, latestAssessment }: HoneypotStatus): Status {
  if (status === 'unavailable') return { tone: 'danger', label: 'Unavailable', detail: 'The latest assessment found that the honeypot or an expected service was not available.' };
  if (status === 'available') {
    if (latestAssessment?.state === 'completed') switch (latestAssessment.overallResult) {
      case 'Passed': return { tone: 'success', label: 'Healthy', detail: 'Every check in the latest assessment passed.' };
      case 'Warning': return { tone: 'warning', label: 'Warnings', detail: 'The honeypot is available, but some checks gave warnings.' };
      case 'Failed': return { tone: 'danger', label: 'Checks failed', detail: 'The honeypot is available, but some checks failed.' };
    }
    return { tone: 'unknown', label: 'Partly assessed', detail: 'The honeypot was available, but not every check could be completed.' };
  }
  if (statusReason === 'never_assessed') return { tone: 'unknown', label: 'Not assessed', detail: 'This honeypot has no completed assessment.' };
  if (statusReason === 'outdated') return { tone: 'unknown', label: 'Outdated', detail: 'The latest assessment is more than 24 hours old, so the current status is unknown.' };
  return { tone: 'unknown', label: 'Unknown', detail: 'The latest assessment could not check whether the honeypot is available.' };
}
