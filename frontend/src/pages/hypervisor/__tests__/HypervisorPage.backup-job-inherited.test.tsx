// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Proxmox leaves the mode and the compression out of a backup job that takes them from its node's settings, and the
 * server then answers "". The edit dialog showed "Snapshot" and "zstd" for it and sent "", which the server refuses:
 * such a job could never be edited. A job without compression ("0") read "0" in the list.
 */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { body, installHypervisorFixture } from './hypervisorPageFixture';

vi.setConfig({ testTimeout: 20_000 });

const { state, mount, sent } = installHypervisorFixture();
const JOBS = 'GET /hypervisor/controllers/c1/backup/jobs';
const job = (over: Record<string, unknown>) => ({ id: 'nightly', schedule: '02:00', storage: 'local', vmid: '101', mode: 'stop', compress: 'zstd', enabled: true, mailto: '', node: 'pve1', ...over });

it('an inherited mode and compression are shown as such, and left out of the request', async () => {
  state.answers[JOBS] = [job({ mode: '', compress: '' })];
  state.answers['POST /hypervisor/controllers/c1/backup/jobs/review'] = (config: { data?: unknown }) => {
    const { settings, ...rest } = JSON.parse(String(config.data));
    return { expected_digest: 'a'.repeat(64), warnings: [], snapshot: { ...rest, before: null, desired: { ...settings, enabled: Number(settings.enabled) } } };
  };
  const user = userEvent.setup();
  mount('backup');
  const row = (await screen.findByText('nightly')).closest('tr') as HTMLElement;
  expect(within(row).getAllByText('Inherited')).toHaveLength(2);
  await user.click(within(row).getAllByRole('button')[0]);
  expect(await screen.findByLabelText('Mode')).toHaveDisplayValue('Inherited');
  expect(screen.getByLabelText('Compression')).toHaveDisplayValue('Inherited');
  await user.click(screen.getByRole('button', { name: 'Review backup schedule' }));
  await waitFor(() => expect(sent('post', /backup\/jobs\/review$/)).toHaveLength(1));
  expect(body(sent('post', /backup\/jobs\/review$/)[0]).settings).toEqual({ node: 'pve1', storage: 'local', schedule: '02:00', vmid: '101', enabled: true });
  // The review is accepted without them.
  expect(await screen.findByLabelText(/Type the exact job ID:/)).toBeInTheDocument();
});

it('the list says "None" for a job without compression, and names the mode in words', async () => {
  state.answers[JOBS] = [job({ compress: '0' })];
  mount('backup');
  const row = (await screen.findByText('nightly')).closest('tr') as HTMLElement;
  expect(within(row).getByText('None')).toBeInTheDocument();
  expect(within(row).getByText('Stop')).toBeInTheDocument();
});
