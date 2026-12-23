// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The confirmation of a prune spoke of "the retention policy below" and showed none, nor which guests it covers: the
 * values typed for one guest, or for all of them, were gone from view at the moment that counts. And a store list
 * that could not be read looked like a node without backup stores.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils';
import { useUIStore } from '@/stores';
import { BackupAgeTab } from '../BackupAgeTab';

const api = vi.hoisted(() => ({ getBackupAgeReport: vi.fn(), getStorage: vi.fn(), getPrunePreview: vi.fn(), stageBackupPrune: vi.fn() }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, hypervisorApi: api };
});

beforeEach(() => {
  useUIStore.setState({ readOnlyMode: false });
  api.getBackupAgeReport.mockReset().mockResolvedValue({ data: [] });
  api.getStorage.mockReset().mockResolvedValue({ data: [{ storage: 'nas', content: 'backup,iso' }] });
});
async function open() {
  const user = userEvent.setup();
  renderWithProviders(<BackupAgeTab controllerId="c1" nodes={[{ node: 'pve1' } as never]} />);
  await user.click(await screen.findByText('Prune backups'));
  return user;
}

it('names the guests and the keep values it deletes by', async () => {
  const user = await open();
  await user.click(screen.getByRole('combobox', { name: 'Storage (backup-capable)' }));
  await user.click(await screen.findByRole('option', { name: 'nas' }));
  await user.type(screen.getByLabelText('Keep last'), '2');
  await user.type(screen.getByLabelText('Keep weekly'), '4');

  await user.click(screen.getByRole('button', { name: /Prune now/ }));
  let dialog = await screen.findByRole('dialog');
  expect(dialog).toHaveTextContent('nas');
  expect(dialog).toHaveTextContent('all VMs and containers');
  expect(dialog).toHaveTextContent('Keep last: 2, Keep weekly: 4');
  await user.click(screen.getByRole('button', { name: 'Cancel' }));

  await user.type(screen.getByLabelText('VMID filter (optional)'), '104');
  await user.click(screen.getByRole('button', { name: /Prune now/ }));
  dialog = await screen.findByRole('dialog');
  expect(dialog).toHaveTextContent('VMID 104');
  expect(dialog).not.toHaveTextContent('all VMs and containers');
});

it('says that the stores could not be read, and offers to read them again', async () => {
  api.getStorage.mockRejectedValue(new Error('Proxmox did not answer'));
  const user = await open();
  expect(await screen.findByText(/storage pools could not be read/i)).toBeInTheDocument();
  api.getStorage.mockResolvedValue({ data: [{ storage: 'nas', content: 'backup' }] });
  await user.click(screen.getByRole('button', { name: 'Retry' }));
  await user.click(await screen.findByRole('combobox', { name: 'Storage (backup-capable)' }));
  expect(await screen.findByRole('option', { name: 'nas' })).toBeInTheDocument();
});
