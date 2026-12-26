// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Read-only mode refuses every change of a guest. Snapshot, clone, migrate, resize, back up now, edit config, the bulk
 * bar, Start in the row menu and the guest drawer stayed usable, and then said that the request may have reached
 * Proxmox. They are off now, and say why.
 */
import { configure, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it } from 'vitest';
import { useUIStore } from '@/stores';
import { guest, guests, installHypervisorFixture, node } from './hypervisorPageFixture';

const { state, mount, sent } = installHypervisorFixture();
const API = '/hypervisor/controllers/c1';
// Below the test's own limit, so that a failure names what is missing.
configure({ asyncUtilTimeout: 4_000 });
const WHY = 'Device writes are disabled in read-only mode.';

beforeEach(() => {
  useUIStore.setState({ readOnlyMode: true });
  state.answers[`GET ${API}/nodes`] = [node('pve1'), node('pve2')];
  state.answers[`GET ${API}/vms`] = guests([guest(101), guest(102, { status: 'stopped' })]);
  state.answers[`GET ${API}/nodes/pve1/qemu/101/config`] = { digest: 'a'.repeat(40), name: 'guest-101', scsi0: 'local-lvm:vm-101-disk-0,size=32G' };
  state.answers[`GET ${API}/nodes/pve1/qemu/101/cloudinit`] = { ciuser: 'demo' };
});

async function row(name: string) {
  mount('vms');
  return (await screen.findByText(name)).closest('tr')!;
}

it.each([
  ['Create snapshot', 'Create snapshot'],
  ['Clone', 'Clone'],
  ['Migrate', 'Migrate'],
  ['Resize disk', 'Resize'],
  ['Back up now', 'Start backup'],
  ['Edit config', 'Save changes'],
])('%s says why it is off', async (item, submit) => {
  const user = userEvent.setup();
  await user.click(within(await row('guest-101')).getByRole('button', { name: 'More actions' }));
  await user.click(await screen.findByRole('menuitem', { name: item }));
  const dialog = await screen.findByRole('dialog');
  expect(await within(dialog).findByText(WHY)).toBeInTheDocument();
  // Clone and Migrate wait for an answer of the person too; with it they are still off.
  if (item === 'Clone') await user.type(within(dialog).getByRole('spinbutton'), '150');
  if (item === 'Migrate') {
    await user.click(within(dialog).getByRole('combobox', { name: 'Target node' }));
    await user.click(await screen.findByRole('option', { name: 'pve2' }));
  }
  if (item === 'Resize disk') await within(dialog).findByRole('option', { name: /scsi0/ });
  expect(within(dialog).getByRole('button', { name: submit })).toBeDisabled();
});

it('Start in the row menu sends nothing and says why', async () => {
  const user = userEvent.setup();
  await user.click(within(await row('guest-102')).getByRole('button', { name: 'More actions' }));
  await user.click(await screen.findByRole('menuitem', { name: 'Start' }));
  expect(await screen.findByText(WHY)).toBeInTheDocument();
  expect(sent('post', /\/action$/)).toHaveLength(0);
});

it('the bar for several guests says why its buttons are off', async () => {
  const user = userEvent.setup();
  await user.click(within(await row('guest-101')).getByRole('checkbox'));
  expect(await screen.findByText(WHY)).toBeInTheDocument();
  for (const name of ['Start', 'Shutdown', 'Force stop', 'Reboot', 'Migrate', 'Delete']) {
    expect(screen.getByRole('button', { name })).toBeDisabled();
  }
});

it('the guest drawer says why its buttons are off', async () => {
  const user = userEvent.setup();
  await user.click(within(await row('guest-101')).getByText('guest-101'));
  const drawer = await screen.findByRole('dialog');
  expect(within(drawer).getByText(WHY)).toBeInTheDocument();
  expect(within(drawer).getByRole('button', { name: 'Shutdown' })).toBeDisabled();
  await user.click(within(drawer).getByRole('tab', { name: 'Cloud-Init' }));
  const field = await within(drawer).findByDisplayValue('demo');
  await user.type(field, '2');
  await waitFor(() => expect(field).toHaveValue('demo2'));
  expect(within(drawer).getByRole('button', { name: 'Save' })).toBeDisabled();
  expect(within(drawer).getByRole('button', { name: 'Regenerate drive' })).toBeDisabled();
});
