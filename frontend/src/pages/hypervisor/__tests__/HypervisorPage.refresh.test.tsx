// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Refresh read a fixed set of lists (dashboard, nodes, guests, storage, tasks, backup jobs), whichever tab was open.
 * On Pools, HA and the other tabs that do not poll it changed nothing on screen.
 */
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { installHypervisorFixture } from './hypervisorPageFixture';

vi.setConfig({ testTimeout: 20_000 });

const { state, mount, sent } = installHypervisorFixture();

it('Refresh reads the tab on screen again, and not the tabs that are not', async () => {
  state.answers['GET /hypervisor/controllers/c1/pools'] = [{ poolid: 'old-pool', comment: '', members: [] }];
  const user = userEvent.setup();
  mount('pools');
  expect(await screen.findByText('old-pool')).toBeInTheDocument();
  state.answers['GET /hypervisor/controllers/c1/pools'] = [{ poolid: 'new-pool', comment: '', members: [] }];
  await user.click(screen.getByRole('button', { name: 'Refresh' }));
  expect(await screen.findByText('new-pool')).toBeInTheDocument();
  expect(sent('get', /\/(storage|tasks|backup)/)).toHaveLength(0);
});
