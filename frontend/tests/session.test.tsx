import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, test, vi } from 'vitest';
import { EXPIRED, honeypot, open, overview, serve, session, signedIn } from './server';

afterEach(() => {
  expect(localStorage.length + sessionStorage.length).toBe(0);
});
const enter = async (password = 'synthetic-password'): Promise<void> => {
  await userEvent.type(await screen.findByLabelText('User name'), 'test-user');
  await userEvent.type(screen.getByLabelText('Password'), password);
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
};

test('a signed-out user sees only the sign-in page, whatever the address', async () => {
  const { calls } = serve({ 'GET /auth/session': EXPIRED });
  open('/events');
  expect(await screen.findByRole('heading', { name: 'Sign in to your honeypots' })).toBeInTheDocument();
  expect(screen.queryByRole('navigation')).toBeNull();
  expect(screen.queryByText(/session has ended/)).toBeNull();
  expect(calls.map(({ key }) => key)).toEqual(['GET /auth/session']);
});
test('signs in, then out with the CSRF token', async () => {
  const { calls } = serve({
    'GET /auth/session': EXPIRED,
    'POST /auth/sign-in': () => ({ body: session() }),
    'GET /overview': { body: overview([honeypot()]) },
    'POST /auth/sign-out': { status: 204 },
  });
  open();
  await enter();
  expect(await screen.findByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument();
  expect(screen.getByText('test-user')).toBeInTheDocument();
  expect(JSON.parse(calls.find(({ key }) => key === 'POST /auth/sign-in')!.body)).toEqual({
    username: 'test-user',
    password: 'synthetic-password',
  });
  await userEvent.click(screen.getByRole('button', { name: 'Sign out' }));
  expect(await screen.findByRole('heading', { name: 'Sign in to your honeypots' })).toBeInTheDocument();
  expect(screen.queryByText(/session has ended/)).toBeNull();
  expect(calls.find(({ key }) => key === 'POST /auth/sign-out')!.headers.get('X-CSRF-Token')).toBe('csrf-one');
});
test('a wrong password gives one message and clears the field', async () => {
  serve({
    'GET /auth/session': EXPIRED,
    'POST /auth/sign-in': { status: 401, body: { error: 'invalid_credentials' } },
  });
  open();
  await enter();
  expect(await screen.findByRole('alert')).toHaveTextContent('The user name or password is not correct.');
  expect(screen.getByLabelText('Password')).toHaveValue('');
  expect(screen.getByLabelText('Password')).toHaveFocus();
});
test('says how long to wait after too many attempts', async () => {
  serve({
    'GET /auth/session': EXPIRED,
    'POST /auth/sign-in': { status: 429, body: { error: 'too_many_attempts' }, headers: { 'Retry-After': '610' } },
  });
  open();
  await enter();
  expect(await screen.findByRole('alert')).toHaveTextContent('Try again in 11 minutes.');
});
test('empty fields are not sent', async () => {
  const { calls } = serve({ 'GET /auth/session': EXPIRED });
  open();
  await userEvent.click(await screen.findByRole('button', { name: 'Sign in' }));
  expect(screen.getByRole('alert')).toHaveTextContent('Enter your user name and password.');
  expect(calls).toHaveLength(1);
});

test('an expired session removes the data and returns to the sign-in page', async () => {
  const { routes } = signedIn();
  open();
  expect(await screen.findByText('6 failed logins on Cowrie')).toBeInTheDocument();
  routes['GET /overview'] = EXPIRED;
  await userEvent.click(screen.getByRole('button', { name: 'Refresh' }));
  expect(await screen.findByText('Your session has ended. Sign in again to continue.')).toBeInTheDocument();
  expect(screen.queryByText('6 failed logins on Cowrie')).toBeNull();
  // The next user must not see anything from before.
  routes['POST /auth/sign-in'] = () => ({ body: session() });
  routes['GET /overview'] = { unreachable: true };
  await enter();
  expect(await screen.findByRole('heading', { level: 1, name: '1 alert this week' })).toBeInTheDocument();
  expect(screen.queryByText('6 failed logins on Cowrie')).toBeNull();
});
test('an idle page is cleared once the session has expired', async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const { routes, calls } = signedIn();
  open();
  expect(await screen.findByText('6 failed logins on Cowrie')).toBeInTheDocument();
  routes['GET /auth/session'] = EXPIRED;
  const before = calls.length;
  await act(() => vi.advanceTimersByTimeAsync(29 * 60_000));
  // Checking in the background would keep the session alive for ever.
  expect(calls).toHaveLength(before);
  expect(screen.getByText('6 failed logins on Cowrie')).toBeInTheDocument();
  await act(() => vi.advanceTimersByTimeAsync(70_000));
  expect(screen.getByText(/session has ended/)).toBeInTheDocument();
  expect(screen.queryByText('6 failed logins on Cowrie')).toBeNull();
});
test('a replaced CSRF token is fetched again once', async () => {
  let token = 'csrf-one';
  const { calls } = signedIn({
    'GET /auth/session': () => ({ body: { ...session(), csrfToken: token } }),
    'POST /auth/sign-out': ({ headers }) =>
      headers.get('X-CSRF-Token') === 'csrf-two'
        ? { status: 204 }
        : { status: 403, body: { error: 'invalid_csrf_token' } },
  });
  open();
  await screen.findByText('6 failed logins on Cowrie');
  token = 'csrf-two';
  await userEvent.click(screen.getByRole('button', { name: 'Sign out' }));
  expect(await screen.findByRole('heading', { name: 'Sign in to your honeypots' })).toBeInTheDocument();
  expect(calls.filter(({ key }) => key === 'POST /auth/sign-out')).toHaveLength(2);
});
test('a failed sign-out is reported, not hidden', async () => {
  signedIn({ 'POST /auth/sign-out': { unreachable: true } });
  open();
  await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('You are still signed in.');
});
test('an unreachable server is not mistaken for being signed out', async () => {
  const { routes } = serve({ 'GET /auth/session': { unreachable: true } });
  open();
  expect(await screen.findByRole('heading', { name: 'The server did not answer' })).toBeInTheDocument();
  routes['GET /auth/session'] = EXPIRED;
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
  await waitFor(() => {
    expect(screen.getByRole('heading', { name: 'Sign in to your honeypots' })).toBeInTheDocument();
  });
});
