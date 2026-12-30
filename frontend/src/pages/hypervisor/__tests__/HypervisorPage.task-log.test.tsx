// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The log of a task ended at its 200th line without a word. Proxmox writes the reason of a failed backup or migration
 * in the last lines, so exactly that part was missing.
 */
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import type { InternalAxiosRequestConfig } from 'axios';
import { installHypervisorFixture } from './hypervisorPageFixture';

vi.setConfig({ testTimeout: 30_000 });

const { state, mount } = installHypervisorFixture();
const UPID = 'UPID:pve1:1:1:1:vzdump:101:root@pam:';
const NODE = 'GET /hypervisor/controllers/c1/nodes/pve1';

async function openLog(count: number, last: string) {
  const lines = Array.from({ length: count }, (_, i) => ({ n: i + 1, t: i + 1 === count ? last : `INFO: line ${i + 1}` }));
  state.answers[`${NODE}/tasks`] = [{ upid: UPID, node: 'pve1', type: 'vzdump', status: 'job errors', is_running: false, user: 'root@pam', started_at: null, ended_at: null }];
  state.answers[`${NODE}/tasks/${encodeURIComponent(UPID)}/log`] = ({ params }: InternalAxiosRequestConfig) => lines.slice(params.start, params.start + params.limit);
  mount('tasks');
  await userEvent.setup().click(within((await screen.findByText('root@pam')).closest('tr')!).getByRole('button', { name: /^View log/ }));
  return within(await screen.findByRole('dialog', { name: 'Task log' }));
}

it('shows the last line of a long log, where the reason of a failure stands', async () => {
  const dialog = await openLog(720, 'TASK ERROR: no space left on device');
  expect(await dialog.findByText(/TASK ERROR: no space left on device/)).toHaveTextContent('INFO: line 1 INFO: line 2');
  expect(dialog.queryByText(/lines are shown/)).toBeNull();
});

it('says so when a log is too long to be shown whole', async () => {
  const dialog = await openLog(6000, 'TASK OK');
  expect(await dialog.findByText('The log is longer: only its first 5,000 lines are shown.')).toBeInTheDocument();
});
