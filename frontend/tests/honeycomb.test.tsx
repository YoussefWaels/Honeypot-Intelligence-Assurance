import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, test, vi } from 'vitest';
import type { CheckStatus } from '@/api/types';
import { CheckComb, CheckStrip, score } from '@/components/check-comb';
import { arrangeHours, HourComb, level } from '@/components/hour-comb';
import { ZoneProvider } from '@/components/time';
import { arrangeChecks, arrangeResults } from '@/lib/checks';
import { check } from './server';

// The tests run in UTC, see vite.config.ts.
const NOW = Date.parse('2026-12-22T19:40:00Z'),
  comb = (hours: Array<{ start: string; count: number }>) =>
    render(
      <ZoneProvider>
        <HourComb hours={hours} now={NOW} title={<h2>When</h2>} />
      </ZoneProvider>,
    );
const line = () => screen.getByTestId('comb-line');

test('without events the honeycomb is drawn empty, and never called quiet or zero', () => {
  comb([]);
  const cells = screen.getAllByRole('gridcell');
  // Six whole days, and today up to the current hour.
  expect(cells).toHaveLength(6 * 24 + 20);
  expect(new Set(cells.map((cell) => cell.getAttribute('fill')))).toEqual(new Set(['#11242a']));
  expect(line()).toHaveTextContent('No activity yet');
  expect(cells[0]).toHaveAccessibleName('Wednesday 16 December, 00:00 to 01:00, none recorded');
  expect(document.body.textContent).not.toMatch(/quiet|zero|\b0 events/);
});
test('future hours are not drawn', () => {
  const last = arrangeHours([], 'utc', NOW).at(-1)!;
  expect(last).toMatchObject({ row: 6, hour: 19 });
  expect(arrangeHours([], 'utc', Date.parse('2026-12-22T00:00:00Z'))).toHaveLength(6 * 24 + 1);
});
test('levels have fixed limits', () => {
  expect([0, 1, 3, 4, 10, 11, 25, 26, 50, 51, 9999].map((count) => level(count).name)).toEqual([
    'None recorded',
    '1 to 3',
    '1 to 3',
    '4 to 10',
    '4 to 10',
    '11 to 25',
    '11 to 25',
    '26 to 50',
    '26 to 50',
    'Over 50',
    'Over 50',
  ]);
});
test('names the busiest hour, then the focused one, and the arrow keys move within one tab stop', async () => {
  comb([
    { start: '2026-12-20T03:00:00Z', count: 67 },
    { start: '2026-12-22T19:00:00Z', count: 2 },
  ]);
  expect(line()).toHaveTextContent('Busiest hour: Sunday 20 December, 03:00 to 04:00, 67 events');
  expect(screen.getAllByRole('gridcell').filter((cell) => cell.getAttribute('tabindex') === '0')).toHaveLength(1);
  await userEvent.tab();
  expect(document.activeElement).toHaveAccessibleName('Tuesday 22 December, 19:00 to 20:00, 2 events');
  await userEvent.keyboard('{ArrowRight}');
  expect(line()).toHaveTextContent('19:00 to 20:00, 2 events');
  await userEvent.keyboard('{ArrowUp}{ArrowUp}{Home}{ArrowRight}{ArrowRight}{ArrowRight}');
  expect(document.activeElement).toHaveAccessibleName('Sunday 20 December, 03:00 to 04:00, 67 events');
  await userEvent.keyboard('{End}{ArrowDown}{ArrowDown}');
  expect(line()).toHaveTextContent('Tuesday 22 December, 19:00');
  await userEvent.tab();
  expect(document.activeElement).toBe(document.body);
  expect(within(screen.getByRole('table')).getByText('67')).toBeInTheDocument();
});

const STATUSES = {
  'health.honeypot-container': 'Passed',
  'network.isolation': 'Warning',
  'pipeline.collection-gaps': 'Failed',
  'pipeline.rabbitmq': 'Not Assessed',
} as const satisfies Record<string, CheckStatus>;
test('each check status has its own look, and a missing check never looks passed', async () => {
  const cells = arrangeChecks(
      Object.entries(STATUSES).map(([id, status]) => check(id, status, { category: id.split('.')[0], title: id })),
    ),
    pick = vi.fn();
  render(<CheckComb name="Cowrie" cells={cells} onPick={pick} />);
  const buttons = screen.getAllByRole('button');
  expect(buttons).toHaveLength(15);
  expect(screen.getByRole('group')).toHaveAccessibleName('Cowrie: 1 passed, 1 warning, 1 failed, 12 not assessed');
  const look = (name: string) => {
    const shape = screen.getByRole('button', { name }).querySelector('path')!;
    return [shape.getAttribute('fill'), shape.getAttribute('stroke-dasharray')];
  };
  expect(look('Health, health.honeypot-container: Passed')).toEqual(['#1c4639', null]);
  expect(look('Network, network.isolation: Warning')).toEqual(['#54361d', null]);
  expect(look('Event collection, pipeline.collection-gaps: Failed')).toEqual(['#ff7468', null]);
  expect(look('Pipeline, pipeline.rabbitmq: Not assessed')).toEqual(['transparent', '3 3']);
  expect(look('Configuration, Container mounts: Not assessed')).toEqual(['transparent', '3 3']);
  expect(score(cells)).toBe('1 of 15 passed');
  buttons[0]!.focus();
  await userEvent.keyboard('{Enter}');
  await userEvent.click(buttons[14]!);
  expect(pick.mock.calls).toEqual([['health.honeypot-container'], ['pipeline.collection-gaps']]);
});
test('checks of another version keep 15 cells, in area order', () => {
  const cells = arrangeChecks([
    check('network.new', 'Passed', { category: 'network' }),
    check('other.new', 'Failed', { category: 'other' }),
  ]);
  expect(cells).toHaveLength(15);
  expect(cells.map(({ area }) => area)).toEqual(
    [...cells.map(({ area }) => area)].sort(
      (a, b) =>
        ['Health', 'Network', 'Configuration', 'Pipeline', 'Event collection', 'other'].indexOf(a) -
        ['Health', 'Network', 'Configuration', 'Pipeline', 'Event collection', 'other'].indexOf(b),
    ),
  );
  render(<CheckStrip statuses={arrangeResults(STATUSES)} />);
  expect(screen.getByRole('img')).toHaveAccessibleName('1 passed, 1 warning, 1 failed, 12 not assessed');
});
