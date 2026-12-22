import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { ApiError, errorMessage } from '@/api/client';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Field, Input } from '@/components/ui/field';
import { useSession } from '@/session/session';

function message(error: unknown): string {
  if (error instanceof ApiError && error.code === 'too_many_attempts') {
    const minutes = Math.ceil((error.retryAfterSeconds ?? 60) / 60);
    return `Too many attempts. Try again in ${minutes} ${minutes === 1 ? 'minute' : 'minutes'}.`;
  }
  // Too long to be valid is simply wrong, as far as the user is concerned.
  return error instanceof ApiError && ['invalid_credentials', 'invalid_request'].includes(error.code) ? 'The user name or password is not correct.' : errorMessage(error);
}
export function SignInPage({ ended }: { ended: boolean }): ReactNode {
  const { signIn } = useSession(), [error, setError] = useState<string | null>(null), [busy, setBusy] = useState(false);
  const username = useRef<HTMLInputElement>(null), password = useRef<HTMLInputElement>(null);
  useEffect(() => { document.title = 'Sign in - HIA Workbench'; username.current?.focus(); }, []);
  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    const name = username.current!, secret = password.current!;
    if (busy) return;
    if (!name.value || !secret.value) { setError('Enter your user name and password.'); (name.value ? secret : name).focus(); return; }
    setBusy(true); setError(null);
    try { await signIn(name.value.trim(), secret.value); }
    // The password is never kept in the page's state, and is cleared after each failure.
    catch (failure) { setError(message(failure)); setBusy(false); secret.value = ''; secret.focus(); }
  };
  return <main className="flex min-h-dvh items-center justify-center p-4"><Card className="w-full max-w-sm p-7">
    <p className="text-xl font-bold text-info">HIA</p><h1 className="mt-4 text-2xl font-bold">Sign in</h1><p className="mt-1 text-sm text-muted-foreground">Honeypot Intelligence & Assurance Workbench</p>
    {ended && !error && <p role="status" className="mt-5 rounded-md border border-input p-3 text-sm text-subtle">Your session has ended. Sign in again to continue.</p>}
    {error && <p role="alert" id="sign-in-error" className="mt-5 rounded-md border border-danger/60 p-3 text-sm text-danger">{error}</p>}
    <form method="post" noValidate className="mt-5 space-y-4" onSubmit={(event) => { void submit(event); }}>
      <Field label="User name"><Input ref={username} name="username" autoComplete="username" autoCapitalize="none" spellCheck={false} maxLength={128} aria-describedby={error ? 'sign-in-error' : undefined} /></Field>
      <Field label="Password"><Input ref={password} name="password" type="password" autoComplete="current-password" maxLength={1024} aria-describedby={error ? 'sign-in-error' : undefined} /></Field>
      <Button type="submit" className="w-full" disabled={busy}>{busy ? 'Signing in' : 'Sign in'}</Button>
    </form></Card></main>;
}
