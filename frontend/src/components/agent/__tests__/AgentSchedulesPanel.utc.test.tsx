// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The server reads the cron of a scan in UTC. The panel said "Daily at 02:00", which is 21:00 the evening before in New York. */
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils/render';
import { AgentSchedulesPanel } from '../AgentSchedulesPanel';

vi.mock('@/lib/api/agents', () => ({ agentSchedulesApi: { list: vi.fn(async () => ({ data: [] })), create: vi.fn(), update: vi.fn(), remove: vi.fn(), listRuns: vi.fn() } }));

let tz: string | undefined;
beforeEach(() => { tz = process.env.TZ; process.env.TZ = 'Asia/Kathmandu'; });
afterEach(() => { if (tz === undefined) delete process.env.TZ; else process.env.TZ = tz; });

it("says that the time is UTC, and what 02:00 UTC is on the reader's clock", async () => {
  const user = userEvent.setup();
  renderWithProviders(<AgentSchedulesPanel siteId="site-1" />);
  await user.click((await screen.findAllByRole('button', { name: 'New schedule' }))[0]);
  const dialog = await screen.findByRole('dialog');
  expect(within(dialog).getByText('Cron (preset or custom, in UTC)')).toBeInTheDocument();
  expect(within(dialog).getByText(/^Times are in UTC\. 02:00 UTC is 0?7:45\sAM in your time zone, Asia\/Kathmandu\.$/)).toBeInTheDocument();
  await user.click(within(dialog).getByRole('combobox', { name: 'Cron (preset or custom, in UTC)' }));
  expect(await screen.findByRole('option', { name: 'Daily at 02:00 UTC (0 2 * * *)' })).toBeInTheDocument();
});
