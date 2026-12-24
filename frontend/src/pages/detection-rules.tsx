import { useQueryClient, type QueryClient } from '@tanstack/react-query';
import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { Link, useParams } from 'react-router';
import { api, ApiError, errorMessage } from '@/api/client';
import { useDetectionRules, useRuleHistory } from '@/api/queries';
import type { DetectionRule } from '@/api/types';
import { BackLink, Facts, PageHeader } from '@/components/page';
import { QueryView } from '@/components/states';
import { SeverityBadge } from '@/components/status';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { Card, CardTitle, DisplayTitle } from '@/components/ui/card';
import { Field, Input } from '@/components/ui/field';
import { Switch } from '@/components/ui/switch';
import { capital, condition, scope, shortCondition } from '@/lib/rules';
import { alertsLink } from '@/lib/search';
import { formatWindow, units } from '@/lib/time';
import { AlertTabs, switchedOn } from './alerts';

type Message = { tone: 'good' | 'bad'; text: string };
function Result({ message }: { message: Message | null }): ReactNode {
  return (
    <p
      role={message?.tone === 'bad' ? 'alert' : 'status'}
      className={message ? (message.tone === 'bad' ? 'text-failed' : '') : 'sr-only'}
    >
      {message?.text}
    </p>
  );
}
/** Shows the saved rule at once, and then loads the list again. */
const show = (queries: QueryClient, saved: Omit<DetectionRule, 'alerts'>): void => {
  queries.setQueryData<{ items: DetectionRule[] }>(
    ['detection-rules'],
    (old) => old && { items: old.items.map((rule) => (rule.key === saved.key ? { ...rule, ...saved } : rule)) },
  );
};
const refused = (error: unknown): string =>
  error instanceof ApiError && error.code === 'unreachable'
    ? 'The server did not answer, so it is not known whether the change was saved. Check the current rule above before trying again.'
    : `Not saved. ${errorMessage(error)}`;
/** Switches a rule on or off at once. Its numbers stay. */
function useSwitch(): { busy: string | null; message: Message | null; flip: (rule: DetectionRule) => Promise<void> } {
  const queries = useQueryClient(),
    [busy, setBusy] = useState<string | null>(null),
    [message, setMessage] = useState<Message | null>(null);
  return {
    busy,
    message,
    flip: async ({ key, title, revisionId, enabled, threshold, windowSeconds }) => {
      if (busy) return;
      setBusy(key);
      setMessage(null);
      try {
        show(
          queries,
          await api.saveRule(key, { baseRevisionId: revisionId, enabled: !enabled, threshold, windowSeconds }),
        );
        setMessage({
          tone: 'good',
          text: `${title} is now switched ${enabled ? 'off. It raises no more alerts, and its existing alerts stay.' : 'on. It looks at events analysed from now on.'}`,
        });
      } catch (error) {
        setMessage({
          tone: 'bad',
          text:
            error instanceof ApiError && error.code === 'settings_changed'
              ? `Not saved: ${title} was changed by someone else in the meantime. The list is now up to date.`
              : refused(error),
        });
      } finally {
        setBusy(null);
        void queries.invalidateQueries({ queryKey: ['detection-rules'] });
      }
    },
  };
}

export function DetectionRulesPage(): ReactNode {
  const query = useDetectionRules(),
    { busy, message, flip } = useSwitch();
  return (
    <>
      <PageHeader
        title="Detection rules"
        subtitle="Every new event is compared with these rules. Open a rule to see how it works or to change its numbers."
        actions={<AlertTabs />}
      />
      <Result message={message} />
      <QueryView query={query} loading="h-96">
        {({ items }) => (
          <>
            <p className="-mb-2 text-text-muted">{switchedOn(items)} Changes affect new analysis only.</p>
            {[...new Set(items.map(({ category }) => category))].map((category) => (
              <Card key={category} className="overflow-hidden p-0">
                <CardTitle className="p-5 pb-3.5">{category}</CardTitle>
                <ul aria-label={category}>
                  {items
                    .filter((rule) => rule.category === category)
                    .map((rule) => (
                      <RuleRow
                        key={rule.key}
                        rule={rule}
                        busy={busy === rule.key}
                        onFlip={() => {
                          void flip(rule);
                        }}
                      />
                    ))}
                </ul>
              </Card>
            ))}
          </>
        )}
      </QueryView>
    </>
  );
}
function RuleRow({ rule, busy, onFlip }: { rule: DetectionRule; busy: boolean; onFlip: () => void }): ReactNode {
  return (
    <li className="flex flex-wrap items-center gap-x-[22px] gap-y-2.5 border-t px-5 py-[13px]">
      <span className="flex w-[106px] shrink-0">
        <SeverityBadge value={rule.severity} />
      </span>
      <div className="min-w-0 flex-[2_1_260px]">
        <Link to={`/alerts/settings/${rule.key}`} className="link font-semibold">
          {rule.title}
        </Link>
        <p className="mt-0.5 text-sm text-text-muted">
          {rule.threshold === 1 && rule.kind !== 'sequence' ? rule.explanation : capital(shortCondition(rule))}
        </p>
      </div>
      <span className="flex-[0_0_90px] text-sm">
        {rule.alerts ? (
          <Link
            {...alertsLink({ period: 'all', rule: rule.key })}
            className="link"
            aria-label={`${units(rule.alerts, 'alert')} of ${rule.title}`}
          >
            {units(rule.alerts, 'alert')}
          </Link>
        ) : (
          <span className="text-text-muted">No alerts</span>
        )}
      </span>
      <Switch label={rule.title} checked={rule.enabled} busy={busy} onChange={onFlip} />
    </li>
  );
}

const Back = (): ReactNode => <BackLink to="/alerts/settings">All rules</BackLink>;
export function DetectionRulePage(): ReactNode {
  const { key = '' } = useParams(),
    query = useDetectionRules(),
    history = useRuleHistory(key),
    { busy, message, flip } = useSwitch(),
    rule = query.data?.items.find((item) => item.key === key);
  if (query.data && !rule)
    return (
      <>
        <Back />
        <PageHeader key="missing" title="Rule not found" subtitle="No rule has this address." />
      </>
    );
  return (
    <>
      <Back />
      <PageHeader
        title={rule?.title ?? 'Detection rule'}
        subtitle={rule && `${rule.category}, ${rule.severity} severity`}
        actions={<AlertTabs />}
      />
      <div className="flex flex-wrap items-start gap-5">
        <Card className="grid flex-[999_1_460px] gap-5">
          <QueryView query={query} loading="h-80">
            {() =>
              rule && (
                <>
                  <div>
                    <div className="flex flex-wrap items-center justify-between gap-x-5">
                      <DisplayTitle>How it works</DisplayTitle>
                      <Switch
                        label={rule.title}
                        checked={rule.enabled}
                        busy={busy !== null}
                        onChange={() => {
                          void flip(rule);
                        }}
                      />
                    </div>
                    <p className="mt-1.5">
                      <strong className="font-semibold">In use now:</strong>{' '}
                      {rule.enabled
                        ? `an alert is raised by ${condition(rule)}, ${scope(rule)}.`
                        : 'the rule is switched off, so it raises no alerts.'}
                    </p>
                    <p className="mt-1.5 text-text-muted">{rule.explanation}</p>
                    <p className="mt-1.5 text-text-muted">{rule.meaning}</p>
                  </div>
                  <Result message={message} />
                  <SettingsForm current={rule} />
                </>
              )
            }
          </QueryView>
        </Card>
        <Card className="flex-[1_1_320px] overflow-hidden p-0">
          <CardTitle className="p-5 pb-3.5">Rule history</CardTitle>
          <QueryView query={history} loading="m-5 h-32 w-auto">
            {({ items, truncated }) =>
              rule && (
                <>
                  <ol aria-label="Rule history">
                    {items.map((revision, index) => (
                      <li key={revision.revisionId} className="border-t px-5 py-[13px]">
                        <div className="flex justify-between gap-3">
                          <span className="font-semibold">
                            {capital(shortCondition({ ...rule, ...revision }))}
                            {!revision.enabled && ', switched off'}
                          </span>
                          <span className={index ? 'text-text-muted' : 'font-semibold'}>
                            {index ? 'Replaced' : 'In use'}
                          </span>
                        </div>
                        <p className="mt-0.5 text-sm text-text-muted">
                          Since <Time value={revision.createdAt} short />
                        </p>
                        <p className="mt-0.5 font-mono text-xs text-text-muted [overflow-wrap:anywhere]">
                          {revision.revisionId}
                        </p>
                      </li>
                    ))}
                  </ol>
                  {truncated && (
                    <p className="border-t px-5 py-3.5 text-text-muted">
                      Only the latest {items.length} revisions are shown.
                    </p>
                  )}
                </>
              )
            }
          </QueryView>
        </Card>
      </div>
    </>
  );
}

type Name = keyof DetectionRule['limits'];
const wrong = ([least, most]: [number, number], text: string): string | null => {
  const value = Number(text);
  return /^\d{1,6}$/.test(text.trim()) && value >= least && value <= most
    ? null
    : `Enter a whole number from ${least} to ${most.toLocaleString()}.`;
};
/** One matching event is always enough for some rules. Then only the time can be changed. */
function SettingsForm({ current }: { current: DetectionRule }): ReactNode {
  const queries = useQueryClient(),
    [values, setValues] = useState({
      threshold: String(current.threshold),
      windowSeconds: String(current.windowSeconds),
    }),
    [errors, setErrors] = useState<Partial<Record<Name, string>>>({});
  // The revision that the person saw when reviewing. If another one is in use by then, the server refuses the change.
  const [base, setBase] = useState<DetectionRule | null>(null),
    [message, setMessage] = useState<Message | null>(null),
    [busy, setBusy] = useState(false),
    confirm = useRef<HTMLHeadingElement>(null),
    review = useRef<HTMLButtonElement>(null),
    id = useId();
  useEffect(() => {
    if (base) confirm.current?.focus();
  }, [base]);
  const { limits, defaults } = current,
    fixed = limits.threshold[0] === limits.threshold[1],
    shown: Name[] = fixed ? ['windowSeconds'] : ['threshold', 'windowSeconds'];
  const names: Record<Name, string> = {
    threshold: capital(current.kind === 'distinct' ? `different ${current.units}` : current.units),
    windowSeconds: fixed ? 'Same alert for, in seconds' : 'Within, in seconds',
  };
  const next = { threshold: Number(values.threshold), windowSeconds: Number(values.windowSeconds) };
  const start = (): void => {
    const found = Object.fromEntries(
      shown.flatMap((name) => {
        const error = wrong(limits[name], values[name]);
        return error ? [[name, error]] : [];
      }),
    );
    setErrors(found);
    setMessage(null);
    if (Object.keys(found).length) return;
    if (next.threshold === current.threshold && next.windowSeconds === current.windowSeconds)
      setMessage({ tone: 'bad', text: 'These values are already in use. Nothing was saved.' });
    else setBase(current);
  };
  const amount = (value: number): string => `${value} ${value === 1 ? current.unit : current.units}`;
  const close = (result: Message | null): void => {
    setBase(null);
    setMessage(result);
    review.current?.focus();
  };
  const save = async (): Promise<void> => {
    if (!base || busy) return;
    setBusy(true);
    try {
      show(queries, await api.saveRule(base.key, { baseRevisionId: base.revisionId, enabled: base.enabled, ...next }));
      close({ tone: 'good', text: 'Saved. Events analysed from now on use these settings.' });
    } catch (error) {
      close({
        tone: 'bad',
        text:
          error instanceof ApiError && error.code === 'settings_changed'
            ? 'Not saved: the settings were changed by someone else in the meantime. The current rule above is up to date and your values are still here. Review them again.'
            : refused(error),
      });
    } finally {
      setBusy(false);
      void queries.invalidateQueries({ queryKey: ['detection-rules'] });
    }
  };
  const valid = shown.every((name) => !wrong(limits[name], values[name]));
  return (
    <div className="grid gap-5">
      <form
        noValidate
        className="grid gap-5"
        onSubmit={(event) => {
          event.preventDefault();
          if (!base) start();
        }}
      >
        <div className="flex flex-wrap items-start gap-4">
          {shown.map((name) => (
            <div key={name} className="min-w-0 flex-[1_1_180px]">
              <Field label={names[name]}>
                <Input
                  inputMode="numeric"
                  autoComplete="off"
                  maxLength={6}
                  readOnly={base !== null}
                  value={values[name]}
                  aria-invalid={Boolean(errors[name])}
                  aria-describedby={`${id}-${name}`}
                  onChange={(event) => {
                    setValues({ ...values, [name]: event.target.value });
                  }}
                />
              </Field>
              <p
                id={`${id}-${name}`}
                role={errors[name] ? 'alert' : undefined}
                className={errors[name] ? 'mt-1.5 text-sm text-failed' : 'mt-1.5 text-sm text-text-muted'}
              >
                {errors[name] ??
                  `${limits[name][0]} to ${limits[name][1].toLocaleString()}. Default: ${defaults[name].toLocaleString()}`}
              </p>
            </div>
          ))}
        </div>
        {valid && current.kind !== 'sequence' && next.threshold > 1 && <Picture rule={{ ...current, ...next }} />}
        <p className="text-text-muted">
          {fixed ? `One ${current.unit} is enough for an alert. ` : ''}More of the same belongs to that alert until none
          comes for this time.
        </p>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2.5">
          <Button ref={review} type="submit" aria-disabled={base !== null}>
            Save rule
          </Button>
          <span className="min-w-0 flex-[1_1_16rem] text-text-muted">
            Changes affect new analysis only. Existing alerts stay as they are.
          </span>
        </div>
      </form>
      {base && (
        <section
          aria-labelledby={`${id}-confirm`}
          className="rounded-[10px] border border-[#6f8f98] bg-page px-[18px] py-4"
        >
          <h3 id={`${id}-confirm`} ref={confirm} tabIndex={-1} className="font-semibold outline-none">
            {fixed
              ? `Change the time to ${units(next.windowSeconds, 'second')}?`
              : `Change the rule to ${shortCondition({ ...base, ...next })}?`}
          </h3>
          <Facts
            items={[
              ...(fixed
                ? []
                : [
                    [names.threshold, <Change from={amount(base.threshold)} to={amount(next.threshold)} />] as [
                      string,
                      ReactNode,
                    ],
                  ]),
              ['Time window', <Change from={formatWindow(base.windowSeconds)} to={formatWindow(next.windowSeconds)} />],
            ]}
          />
          <p className="mt-2 text-text-muted">
            {fixed ? (
              'A shorter time can raise more alerts for one activity. '
            ) : (
              <>
                {next.threshold < base.threshold || next.windowSeconds > base.windowSeconds
                  ? 'A lower number or a longer time can raise more alerts. '
                  : ''}
                {next.threshold > base.threshold || next.windowSeconds < base.windowSeconds
                  ? 'A higher number or a shorter time can miss slower attempts. '
                  : ''}
              </>
            )}
            It applies to events analysed from now on. Past events are not checked again.
          </p>
          <div className="mt-3.5 flex flex-wrap gap-2.5">
            <Button
              aria-disabled={busy}
              onClick={() => {
                void save();
              }}
            >
              {busy ? 'Saving' : 'Change rule'}
            </Button>
            <Button
              variant="outline"
              size="lg"
              aria-disabled={busy}
              onClick={() => {
                if (!busy) close(null);
              }}
            >
              Keep current rule
            </Button>
          </div>
        </section>
      )}
      <Result message={message} />
    </div>
  );
}
/** That many events, spread over the time window. */
function Picture({ rule }: { rule: DetectionRule }): ReactNode {
  const { threshold, windowSeconds, unit } = rule;
  return (
    <div>
      <div role="img" aria-label={shortCondition(rule)} className="relative h-[34px] rounded-[6px] bg-selected">
        {Array.from({ length: threshold }, (_, index) => (
          <span
            key={index}
            className="absolute top-[11px] -ml-1.5 size-3 rounded-full bg-[#ffdc85]"
            style={{ left: `${3 + (94 * index) / (threshold - 1)}%` }}
          />
        ))}
      </div>
      <div aria-hidden className="mt-1.5 flex justify-between text-xs text-text-muted">
        <span>First {unit}</span>
        <span>{units(windowSeconds, 'second')} later</span>
      </div>
    </div>
  );
}
const Change = ({ from, to }: { from: string; to: string }): ReactNode =>
  from === to ? (
    <>{to}, unchanged</>
  ) : (
    <>
      <span className="text-text-muted">{from}, changes to </span>
      <strong className="font-semibold">{to}</strong>
    </>
  );
