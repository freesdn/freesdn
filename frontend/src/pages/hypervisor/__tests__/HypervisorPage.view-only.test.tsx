// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The hypervisor page for an operator: every power, snapshot and create action was usable and ended in a 403. The
 * server asks the role for them: site admin or above.
 */
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it } from 'vitest';
import { expectDisabled, signInAs, VIEW_ONLY_NOTE } from '@/pages/voip/__tests__/viewOnly';
import { guest, guests, installHypervisorFixture } from './hypervisorPageFixture';

const { state, mount } = installHypervisorFixture();
const ACTIONS = ['Shutdown', 'Reboot', 'Create snapshot', 'Clone', 'Migrate', 'Resize disk', 'Back up now', 'Edit config', 'Console (VNC)', 'Delete'];

beforeEach(() => {
  state.answers['GET /hypervisor/controllers/c1/vms'] = guests([guest(101)]);
});

async function openMenu() {
  mount('vms');
  const row = (await screen.findByText('guest-101')).closest('tr')!;
  await userEvent.click(within(row).getByRole('button', { name: 'More actions' }));
  await screen.findByRole('menuitem', { name: 'Snapshots' });
  return row;
}

it('an operator sees the guests and their snapshots, and can change nothing', async () => {
  signInAs('operator', ['hypervisor:read', 'hypervisor.view', 'controller:read']);
  const row = await openMenu();
  expectDisabled(ACTIONS, 'menuitem');
  expect(screen.getByRole('menuitem', { name: 'Snapshots' })).not.toHaveAttribute('aria-disabled', 'true');
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expect(within(row).getByRole('checkbox', { hidden: true })).toBeDisabled();
  expect(screen.getByRole('button', { name: 'Add hypervisor', hidden: true })).toBeDisabled();
});

it('a site admin can use them', async () => {
  signInAs('site_admin', ['hypervisor:*', 'hypervisor.*', 'controller:*']);
  await openMenu();
  expect(screen.getByRole('menuitem', { name: 'Clone' })).not.toHaveAttribute('aria-disabled', 'true');
  expect(screen.queryByText(VIEW_ONLY_NOTE)).not.toBeInTheDocument();
});
