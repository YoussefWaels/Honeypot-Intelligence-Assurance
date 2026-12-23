import { Check, Info, Minus, OctagonAlert, TriangleAlert, X, type LucideIcon } from 'lucide-react';
import type { ReactNode } from 'react';
import type { AssessmentSummary, CheckStatus, HoneypotStatus } from '@/api/types';
import { cn } from '@/lib/utils';

export type Tone = 'success' | 'warning' | 'danger' | 'unknown';
export interface Status {
  tone: Tone;
  label: string;
  detail?: string;
}
/** Each tone has its own icon as well as its own colour. `cell` is for the honeycomb, whose icons are drawn in a 16 × 16 box. */
export const TONES: Readonly<
  Record<
    Tone,
    { icon: LucideIcon; text: string; cell: { fill: string; stroke: string; ink: string; dash?: string; path: string } }
  >
> = {
  success: {
    icon: Check,
    text: 'text-passed',
    cell: { fill: '#1c4639', stroke: '#5fd3a0', ink: '#8be8bd', path: 'M3.5 8.5l3 3 6-7' },
  },
  warning: {
    icon: TriangleAlert,
    text: 'text-warning',
    cell: { fill: '#54361d', stroke: '#ff9f4f', ink: '#ffc08a', path: 'M8 2.5L14.5 13.5H1.5zM8 6.5v3M8 11.5v.01' },
  },
  danger: {
    icon: X,
    text: 'text-failed',
    cell: { fill: '#ff7468', stroke: '#ff7468', ink: '#2b0a07', path: 'M4 4l8 8M12 4l-8 8' },
  },
  unknown: {
    icon: Minus,
    text: 'text-unknown',
    cell: { fill: 'none', stroke: '#7f9aa0', ink: '#a9bfc1', dash: '3 3', path: 'M4 8h8' },
  },
};
export function StatusIcon({ tone, className }: { tone: Tone; className?: string }): ReactNode {
  const { icon: Icon, text } = TONES[tone];
  return <Icon aria-hidden data-tone={tone} strokeWidth={1.8} className={cn('size-5 shrink-0', text, className)} />;
}
const chip =
  'inline-flex items-center gap-2 whitespace-nowrap rounded-[7px] border bg-page px-[11px] py-1 text-sm font-semibold text-text';
export function StatusBadge({ tone, label }: Status): ReactNode {
  return (
    <span
      data-tone={tone}
      className={cn(chip, tone === 'unknown' ? 'border-dashed border-unknown-line' : 'border-transparent')}
    >
      <StatusIcon tone={tone} className="size-4.5" />
      {label}
    </span>
  );
}
/** The same, without a frame, for rows. */
export function StatusText({ tone, label, className }: Status & { className?: string }): ReactNode {
  return (
    <span data-tone={tone} className={cn('inline-flex items-center gap-2', className)}>
      <StatusIcon tone={tone} className="size-4.5" />
      {label}
    </span>
  );
}

const CHECK_TONES: Readonly<Record<CheckStatus, Tone>> = {
  Passed: 'success',
  Warning: 'warning',
  Failed: 'danger',
  'Not Assessed': 'unknown',
};
/** Anything unexpected is shown as unknown, never as a success. */
export const checkStatus = (status: CheckStatus): Status => ({
  tone: CHECK_TONES[status] ?? 'unknown',
  label: status === 'Not Assessed' ? 'Not assessed' : String(status),
});

/** Each severity has its own shape and colour. */
export const severityName = (value: string): string => value.charAt(0).toUpperCase() + value.slice(1);
export function SeverityIcon({ value, className }: { value: string; className?: string }): ReactNode {
  if (value === 'low')
    return <Info aria-hidden strokeWidth={1.8} className={cn('size-5 shrink-0 text-unknown', className)} />;
  return value === 'high' ? (
    <OctagonAlert aria-hidden strokeWidth={1.8} className={cn('size-5 shrink-0 text-failed', className)} />
  ) : (
    <TriangleAlert aria-hidden strokeWidth={1.8} className={cn('size-5 shrink-0 text-warning', className)} />
  );
}
export function SeverityBadge({ value }: { value: string }): ReactNode {
  return (
    <span className={cn(chip, 'border-transparent')}>
      <SeverityIcon value={value} className="size-4.5" />
      {severityName(value)}
    </span>
  );
}

export function assessmentStatus({ state, overallResult }: Pick<AssessmentSummary, 'state' | 'overallResult'>): Status {
  if (state === 'completed' && overallResult) return checkStatus(overallResult);
  return {
    tone: 'unknown',
    label: state === 'running' ? 'Running' : state === 'interrupted' ? 'Interrupted' : 'Unknown',
  };
}
/** The result of the whole assessment, in words. */
export function verdict(assessment: Pick<AssessmentSummary, 'state' | 'overallResult'> | null): Status {
  const status = assessment ? assessmentStatus(assessment) : null;
  if (!status) return { tone: 'unknown', label: 'Not assessed' };
  return {
    ...status,
    label:
      { Passed: 'All passed', Warning: 'Has a warning', Failed: 'Needs fixing', 'Not assessed': 'Partly assessed' }[
        status.label
      ] ?? status.label,
  };
}
/** Whether the honeypot was running when it was last assessed or started. This says nothing about the other checks. */
export function operationalStatus({ status, statusReason }: Pick<HoneypotStatus, 'status' | 'statusReason'>): Status {
  if (status === 'stopped')
    return {
      tone: 'unknown',
      label: 'Stopped',
      detail: 'It was stopped on this website and records nothing until it is started again.',
    };
  if (status === 'available')
    return {
      tone: 'success',
      label: 'Running',
      detail: `The honeypot and its services answered when it was last ${statusReason === 'operation' ? 'started' : 'assessed'}.`,
    };
  if (status === 'unavailable')
    return {
      tone: 'danger',
      label: 'Unavailable',
      detail: 'The latest assessment found that the honeypot or an expected service was not available.',
    };
  if (statusReason === 'outdated')
    return {
      tone: 'unknown',
      label: 'Unknown',
      detail: 'The latest assessment or start is more than 24 hours old, so the current status is unknown.',
    };
  return {
    tone: 'unknown',
    label: 'Unknown',
    detail:
      statusReason === 'never_assessed'
        ? 'This honeypot has no completed assessment.'
        : 'The latest assessment could not check whether the honeypot is available.',
  };
}
/** Healthy means: assessed in the last 24 hours, available, and every check passed. */
export function honeypotHealth(honeypot: HoneypotStatus): Status {
  const { status, statusReason, latestAssessment } = honeypot;
  if (status === 'unavailable' || status === 'stopped') return operationalStatus(honeypot);
  if (status === 'available') {
    if (statusReason === 'operation')
      return {
        tone: 'unknown',
        label: 'Not assessed since it started',
        detail: 'It answered when it was started, but its checks have not run since then.',
      };
    if (latestAssessment?.state === 'completed')
      switch (latestAssessment.overallResult) {
        case 'Passed':
          return { tone: 'success', label: 'Healthy', detail: 'Every check in the latest assessment passed.' };
        case 'Warning':
          return {
            tone: 'warning',
            label: 'Warnings',
            detail: 'The honeypot is available, but some checks gave warnings.',
          };
        case 'Failed':
          return {
            tone: 'danger',
            label: 'Checks failed',
            detail: 'The honeypot is available, but some checks failed.',
          };
      }
    return {
      tone: 'unknown',
      label: 'Partly assessed',
      detail: 'The honeypot was available, but not every check could be completed.',
    };
  }
  const label =
    statusReason === 'never_assessed' ? 'Not assessed' : statusReason === 'outdated' ? 'Outdated' : 'Unknown';
  return { ...operationalStatus(honeypot), label };
}
