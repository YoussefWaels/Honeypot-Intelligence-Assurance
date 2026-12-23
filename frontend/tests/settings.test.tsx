import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, test } from 'vitest';
import { open, retention, signedIn, type Handler } from './server';

const SAVE = 'PUT /retention';
const page = async (more: Record<string, Handler> = {}) => {
  const server = signedIn(more);
  open('/settings');
  await screen.findByRole('radiogroup', { name: 'Keep events for' });
  return { ...server, saved: () => server.calls.filter(({ key }) => key === SAVE).map(({ body }) => JSON.parse(body)) };
};
const choice = (name: RegExp) => screen.getByRole('radio', { name }),
  save = () => userEvent.click(screen.getByRole('button', { name: 'Save' }));

test('every choice says how many events it would delete, and the current one is selected', async () => {
  await page();
  expect(
    within(screen.getByRole('radiogroup'))
      .getAllByRole('radio')
      .map((one) => (one as HTMLInputElement).checked),
  ).toEqual([true, false, false, false, false]);
  expect(choice(/^Forever/)).toBeChecked();
  expect(choice(/^30 days.*700 events/)).toBeInTheDocument();
  expect(choice(/^90 days.*1 event\b/)).toBeInTheDocument();
  expect(choice(/^365 days.*nothing/i)).toBeInTheDocument();
  expect(screen.getByText('1,200')).toBeInTheDocument();
  expect(screen.getByText(/40 of them support an alert/)).toBeInTheDocument();
  expect(screen.getByText('Nothing was deleted automatically yet.')).toBeInTheDocument();
  expect(screen.getByText(/Older backups/)).toBeInTheDocument();
});
test('deleting is confirmed with the number of events, and can be called off', async () => {
  const later = retention({ current: { revisionId: 'k2', keepDays: 30, createdAt: '2026-01-14T00:00:00.000Z' } });
  const { routes, saved } = await page({
    [SAVE]: () => {
      routes['GET /retention'] = { body: later };
      return { body: later.current };
    },
  });
  await userEvent.click(choice(/^30 days/));
  await save();
  expect(screen.getByRole('heading', { name: 'Delete events older than 30 days?' })).toHaveFocus();
  expect(screen.getByRole('region', { name: 'Delete events older than 30 days?' })).toHaveTextContent('700 events');
  await userEvent.click(screen.getByRole('button', { name: 'Keep current setting' }));
  expect(saved()).toEqual([]);
  expect(choice(/^Forever/)).toBeChecked();
  await userEvent.click(choice(/^30 days/));
  await save();
  await userEvent.click(screen.getByRole('button', { name: 'Delete old events' }));
  expect(
    await screen.findByText('Saved. Events older than 30 days are deleted within about a minute, and then once a day.'),
  ).toBeInTheDocument();
  expect(saved()).toEqual([{ baseRevisionId: 'k1', keepDays: 30 }]);
  expect(choice(/^30 days/)).toBeChecked();
});
test('keeping events forever deletes nothing, so it is saved at once', async () => {
  const current = { revisionId: 'k2', keepDays: 90, createdAt: '2026-01-14T00:00:00.000Z' };
  const { saved } = await page({
    'GET /retention': {
      body: retention({
        current,
        lastRun: {
          keepDays: 90,
          startedAt: '2026-01-14T09:00:00.000Z',
          finishedAt: '2026-01-14T09:00:01.000Z',
          deleted: 12,
        },
      }),
    },
    [SAVE]: { body: { ...current, revisionId: 'k3', keepDays: null } },
  });
  expect(screen.getByText(/12 events deleted/)).toBeInTheDocument();
  await userEvent.click(choice(/^Forever/));
  await save();
  expect(await screen.findByText('Saved. Nothing more is deleted automatically.')).toBeInTheDocument();
  expect(saved()).toEqual([{ baseRevisionId: 'k2', keepDays: null }]);
});
test('a setting that is already in use, changed by someone else or not answered is not called saved', async () => {
  const { routes, saved } = await page({ [SAVE]: { status: 409, body: { error: 'settings_changed' } } });
  await save();
  expect(await screen.findByText('This is already the setting. Nothing was changed.')).toBeInTheDocument();
  await userEvent.click(choice(/^90 days/));
  await save();
  await userEvent.click(screen.getByRole('button', { name: 'Delete old events' }));
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'Not saved: the setting was changed by someone else in the meantime.',
  );
  routes[SAVE] = { unreachable: true };
  await save();
  await userEvent.click(screen.getByRole('button', { name: 'Delete old events' }));
  expect(await screen.findByText(/it is not known whether the change was saved/)).toBeInTheDocument();
  expect(saved()).toHaveLength(2);
});
