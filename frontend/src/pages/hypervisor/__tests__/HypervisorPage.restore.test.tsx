// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The restore dialog showed the backup's own store as the target but sent none, and choosing the value already shown
 * fires no change, so the shown target could never be sent: Proxmox then put a VM where the archive says and a
 * container in "local". The store and node chosen for one archive also stayed for the next one. And the message after
 * it said a restore overwrites the guest, while FreeSDN never asks Proxmox to overwrite.
 */
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { body, installHypervisorFixture, MAIN, node } from './hypervisorPageFixture';

// A whole page with dialogs: a busy machine needs more than the usual 5 s.
vi.setConfig({ testTimeout: 20_000 });

const { state, mount, sent } = installHypervisorFixture();
const C = `/hypervisor/controllers/${MAIN}`;
const pool = (storage: string, content: string) => ({ node: 'pve1', storage, storage_type: 'dir', content, active: true, shared: false, used: 1, total: 4, used_percent: 25 });
const VM = 'nas:backup/vzdump-qemu-104-2026_12_01-02_00_00.vma.zst';
const CT = 'nas:backup/vzdump-lxc-205-2026_12_01-02_00_00.tar.zst';

beforeEach(() => {
  state.answers[`GET ${C}/nodes`] = [node('pve1'), node('pve2')];
  for (const n of ['pve1', 'pve2']) state.answers[`GET ${C}/nodes/${n}/storage`] = [pool('nas', 'backup,iso'), pool('fast', 'images,rootdir')];
  state.answers[`GET ${C}/nodes/pve1/storage/nas/content`] = [
    { volid: VM, content: 'backup', format: 'vma.zst', size: 10, vmid: 104 },
    { volid: CT, content: 'backup', format: 'tar.zst', size: 10, vmid: 205 },
  ];
  state.answers['POST /gateway-proxmox-backup/c1/changes/proxmox.backup.restore'] = { id: 'chg-1', status: 'pending', payload: {} };
});

async function openRestore(archive: string) {
  const user = userEvent.setup();
  if (!screen.queryByText(archive)) await user.click(await screen.findByText('nas'));
  const row = (await screen.findByText(archive)).closest('tr')!;
  await user.click(within(row).getByRole('button', { name: /Restore/ }));
  return { user, dialog: await screen.findByRole('dialog', { name: 'Restore from backup' }) };
}
const pick = async (user: ReturnType<typeof userEvent.setup>, dialog: HTMLElement, name: string, option: string) => {
  await user.click(within(dialog).getByRole('combobox', { name }));
  await user.click(await screen.findByRole('option', { name: option }));
};
const staged = () => sent('post', /changes\/proxmox\.backup\.restore$/).map((c) => (body(c) as { payload: Record<string, unknown> }).payload);

it('says a VM goes where the backup says, and sends the store that is chosen', async () => {
  mount('storage');
  const { user, dialog } = await openRestore(VM);
  const store = within(dialog).getByRole('combobox', { name: 'Target storage' });
  expect(store).toHaveTextContent('Same as in the backup');
  expect(within(dialog).getByText(/a VMID in use is refused/)).toBeInTheDocument();
  // "nas" holds backups only: Proxmox cannot put the disks there.
  await user.click(store);
  expect(screen.queryByRole('option', { name: 'nas' })).not.toBeInTheDocument();
  await user.click(screen.getByRole('option', { name: 'fast' }));
  await user.type(within(dialog).getByLabelText('VMID (required)'), '300');
  await user.click(within(dialog).getByRole('button', { name: 'Restore' }));
  await waitFor(() => expect(staged()).toHaveLength(1));
  expect(staged()[0]).toMatchObject({ archive: VM, vmid: 300, node: 'pve1', storage: 'fast' });
  expect(await screen.findByText(/FreeSDN does not ask Proxmox to overwrite/)).toBeInTheDocument();
  expect(screen.queryByText(/overwrites the target guest/)).not.toBeInTheDocument();
});

it('asks for the target store of a container instead of leaving it to Proxmox', async () => {
  mount('storage');
  const { user, dialog } = await openRestore(CT);
  await user.type(within(dialog).getByLabelText('VMID (required)'), '301');
  const restore = within(dialog).getByRole('button', { name: 'Restore' });
  expect(restore).toBeDisabled();
  await pick(user, dialog, 'Target storage', 'fast');
  expect(restore).toBeEnabled();
  await user.click(restore);
  await waitFor(() => expect(staged()).toHaveLength(1));
  expect(staged()[0]).toMatchObject({ archive: CT, vm_type: 'lxc', storage: 'fast' });
});

it('starts the next archive without the target chosen for the one before', async () => {
  mount('storage');
  const { user, dialog } = await openRestore(VM);
  await pick(user, dialog, 'Target node', 'pve2');
  await pick(user, dialog, 'Target storage', 'fast');
  await user.type(within(dialog).getByLabelText('VMID (required)'), '300');
  await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

  const next = (await openRestore(VM)).dialog;
  expect(within(next).getByRole('combobox', { name: 'Target node' })).toHaveTextContent('pve1');
  expect(within(next).getByRole('combobox', { name: 'Target storage' })).toHaveTextContent('Same as in the backup');
  expect(within(next).getByLabelText('VMID (required)')).toHaveValue(null);
});

it('starts empty for another cluster when the one it was opened for is removed', async () => {
  const other = { id: 'c2', name: 'Attic', controller_type: 'proxmox' };
  for (const path of ['nodes', 'nodes/pve1/storage', 'nodes/pve2/storage', 'nodes/pve1/storage/nas/content']) {
    state.answers[`GET /hypervisor/controllers/c2/${path}`] = state.answers[`GET ${C}/${path}`];
  }
  state.controllers = [...state.controllers, other];
  const { queryClient } = mount('storage');
  const { user, dialog } = await openRestore(VM);
  await pick(user, dialog, 'Target node', 'pve2');
  await pick(user, dialog, 'Target storage', 'fast');
  await user.type(within(dialog).getByLabelText('VMID (required)'), '300');
  state.controllers = [other];
  await act(async () => { await queryClient.invalidateQueries({ queryKey: ['controllers'] }); });
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

  const next = (await openRestore(VM)).dialog;
  expect(within(next).getByRole('combobox', { name: 'Target node' })).toHaveTextContent('pve1');
  expect(within(next).getByRole('combobox', { name: 'Target storage' })).toHaveTextContent('Same as in the backup');
  expect(within(next).getByLabelText('VMID (required)')).toHaveValue(null);
});
