import { X } from 'lucide-react';
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { ApiError, errorMessage } from '@/api/client';
import { Logo } from '@/components/logo';
import { Button } from '@/components/ui/button';
import { Field, Input } from '@/components/ui/field';
import { useSession } from '@/session/session';

function message(error: unknown): string {
  if (error instanceof ApiError && error.code === 'too_many_attempts') {
    const minutes = Math.ceil((error.retryAfterSeconds ?? 60) / 60);
    return `Too many attempts. Try again in ${minutes} ${minutes === 1 ? 'minute' : 'minutes'}.`;
  }
  // Too long to be valid is simply wrong, as far as the user is concerned.
  return error instanceof ApiError && ['invalid_credentials', 'invalid_request'].includes(error.code)
    ? 'The user name or password is not correct.'
    : errorMessage(error);
}
export function SignInPage({ ended }: { ended: boolean }): ReactNode {
  const { signIn } = useSession(),
    [error, setError] = useState<string | null>(null),
    [busy, setBusy] = useState(false);
  const username = useRef<HTMLInputElement>(null),
    password = useRef<HTMLInputElement>(null);
  useEffect(() => {
    document.title = 'Sign in - HIA Workbench';
    username.current?.focus();
  }, []);
  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    const name = username.current!,
      secret = password.current!;
    if (busy) return;
    if (!name.value || !secret.value) {
      setError('Enter your user name and password.');
      (name.value ? secret : name).focus();
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await signIn(name.value.trim(), secret.value);
    } catch (failure) {
      // The password is never kept in the page's state, and is cleared after each failure.
      setError(message(failure));
      setBusy(false);
      secret.value = '';
      secret.focus();
    }
  };
  return (
    <div className="flex min-h-dvh flex-wrap">
      <Honeycomb />
      <main className="flex min-w-0 flex-[1_1_400px] items-center justify-center px-8 py-12">
        <div className="w-full max-w-[340px]">
          <p className="flex items-center gap-3">
            <Logo />
            <span className="font-display text-[30px] font-bold">HIA</span>
          </p>
          <h1 className="mt-9 mb-2 font-display text-[30px] leading-[1.15] font-[650] tracking-[-0.015em]">
            Sign in to your honeypots
          </h1>
          <p className="mb-7 text-text-muted">Honeypot Intelligence and Assurance runs only on this computer.</p>
          {ended && !error && (
            <p role="status" className="mb-5 rounded-[10px] border border-[#6f8f98] px-4 py-3">
              Your session has ended. Sign in again to continue.
            </p>
          )}
          {error && (
            <p
              role="alert"
              id="sign-in-error"
              className="mb-5 flex items-start gap-3 rounded-[10px] border border-[#6f8f98] px-4 py-3"
            >
              <X aria-hidden strokeWidth={1.8} className="mt-0.5 size-4.5 shrink-0 text-failed" />
              {error}
            </p>
          )}
          <form
            method="post"
            noValidate
            className="grid gap-4"
            onSubmit={(event) => {
              void submit(event);
            }}
          >
            <Field label="User name">
              <Input
                ref={username}
                name="username"
                autoComplete="username"
                autoCapitalize="none"
                spellCheck={false}
                maxLength={128}
                aria-describedby={error ? 'sign-in-error' : undefined}
              />
            </Field>
            <Field label="Password">
              <Input
                ref={password}
                name="password"
                type="password"
                autoComplete="current-password"
                maxLength={1024}
                aria-describedby={error ? 'sign-in-error' : undefined}
              />
            </Field>
            <Button type="submit" className="mt-2 w-full" disabled={busy}>
              {busy ? 'Signing in' : 'Sign in'}
            </Button>
          </form>
        </div>
      </main>
    </div>
  );
}
const FILLS = ['#4d411f', '#80641f', '#b38422', '#e8ad35', '#ffdc85'];
/** Only decoration, the same on every visit. It fills with honey towards the bottom. */
const CELLS = Array.from({ length: 14 * 10 }, (_, index) => {
  const row = Math.floor(index / 10),
    column = index % 10,
    chance = Math.abs(Math.sin(row * 12.9898 + column * 78.233) * 43758.5453) % 1,
    depth = row / 13,
    fill = chance < depth * 1.15 - 0.28 ? FILLS[Math.min(4, Math.floor(depth * 4.2 * (0.45 + chance)))]! : null;
  return { x: column * 79 + (row % 2) * 39.5, y: row * 68.5 - 20, fill };
});
function Honeycomb(): ReactNode {
  return (
    <div aria-hidden className="relative min-h-[260px] min-w-0 flex-[999_1_480px] overflow-hidden bg-sidebar">
      <svg viewBox="0 0 700 820" preserveAspectRatio="xMidYMid slice" className="absolute inset-0 size-full">
        {CELLS.map(({ x, y, fill }) => (
          <path
            key={`${x} ${y}`}
            d="M0 -44 L38 -22 L38 22 L0 44 L-38 22 L-38 -22 Z"
            transform={`translate(${x} ${y})`}
            fill={fill ?? 'none'}
            stroke={fill ?? '#1d3840'}
            strokeWidth="1.5"
          />
        ))}
      </svg>
    </div>
  );
}
