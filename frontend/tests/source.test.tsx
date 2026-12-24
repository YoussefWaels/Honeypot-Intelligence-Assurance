import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { alert, details, E1, event, events, open, shown, signedIn, source } from './server';

const entry = {
  pathname: '/sources',
  search: '?period=all&with=sourceIp',
  state: { captured: { sourceIp: '192.0.2.10' } },
};
describe('source IP summary', () => {
  it('describes what one address did, where and when, and keeps the address out of the page address and title', async () => {
    const { calls } = signedIn({
      'GET /source-activity': {
        body: source({
          events: 20,
          services: [
            { value: 'ssh', count: 6 },
            { value: null, count: 1 },
          ],
          instances: [
            { value: 'cowrie-lab', honeypotType: 'cowrie', count: 15 },
            { value: 'opencanary-lab', honeypotType: 'opencanary', count: 5 },
          ],
        }),
      },
      'GET /alerts': { body: { items: [alert], nextCursor: null, includesTestActivity: false, total: 9 } },
    });
    open(entry);
    expect(await screen.findByRole('heading', { level: 1, name: 'What 192.0.2.10 did' })).toBeInTheDocument();
    expect(await screen.findByText(/20 events on 2 honeypots, including 6 failed logins/)).toBeInTheDocument();
    expect(screen.getByText('SSH')).toBeInTheDocument();
    // Both lists are cut, and say so.
    expect(screen.getAllByText('All others')).toHaveLength(2);
    expect(await screen.findByText('Only the latest 1 of 9 are listed.')).toBeInTheDocument();
    expect(calls.find(({ key }) => key === 'GET /source-activity')!.url.searchParams.get('sourceIp')).toBe(
      '192.0.2.10',
    );
    expect(`${shown.pathname}${shown.search}${document.title}`).not.toContain('192.0.2.10');
  });
  it('says when nothing was recorded, and asks for an address when there is none', async () => {
    const { calls } = signedIn({
      'GET /source-activity': {
        body: source({
          events: 0,
          failedLogins: 0,
          firstAt: null,
          lastAt: null,
          services: [],
          instances: [],
          eventTypes: [],
        }),
      },
    });
    const { unmount } = open(entry);
    expect(await screen.findByText('Nothing recorded from this address')).toBeInTheDocument();
    unmount();
    calls.length = 0;
    open('/sources');
    expect(await screen.findByText('No address chosen')).toBeInTheDocument();
    expect(calls.some(({ key }) => key === 'GET /source-activity')).toBe(false);
  });
  it('opens from an event that raised no alert', async () => {
    signedIn({
      'GET /events': { body: events([event()]) },
      [`GET /events/${E1}`]: { body: details() },
      'GET /source-activity': { body: source() },
    });
    open(`/events?event=${E1}`);
    await userEvent.click(
      await within(await screen.findByRole('complementary', { name: 'Event details' })).findByRole('link', {
        name: 'Summary of this source IP',
      }),
    );
    expect(await screen.findByRole('heading', { level: 1, name: 'What 192.0.2.10 did' })).toBeInTheDocument();
  });
});
