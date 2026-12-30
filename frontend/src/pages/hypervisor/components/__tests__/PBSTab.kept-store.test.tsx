// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The first backup store of the list was taken by place at every render. Proxmox lists the stores in an order of its own,
 * and the list is read again after every action: with another store in front, an open prune dialog changed to that one
 * and staged the prune of its backups. The store shown is kept by its name now.
 */
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import { PBSTab } from '../PBSTab';

const api = vi.hoisted(() => ({ getStorage: vi.fn(), getPrunePreview: vi.fn(), stageBackupPrune: vi.fn() }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, hypervisorApi: api };
});

const store = (name: string) => ({ storage: name, storage_type: 'pbs', content: 'backup' });
const stores = (...names: string[]) => api.getStorage.mockResolvedValue({ data: names.map(store) });

beforeEach(() => {
  stores('pbs-home', 'pbs-attic');
  api.stageBackupPrune.mockReset().mockResolvedValue({ data: { id: 'c1' } });
  api.getPrunePreview.mockReset().mockResolvedValue({ data: [{ volid: 'x:backup/vm/100/2026-12-01', mark: 'remove' }] });
});

async function openPrune() {
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  renderWithProviders(<PBSTab controllerId="c1" nodes={[{ node: 'pve1' } as never]} />, { queryClient });
  const open = await screen.findByRole('button', { name: /Prune backups/ });
  await waitFor(() => expect(open).toBeEnabled());
  await user.click(open);
  expect(await screen.findByRole('dialog')).toHaveTextContent('pbs-home');
  const readAgain = () => act(async () => { await queryClient.invalidateQueries({ queryKey: ['hypervisor', 'storage'] }); });
  return { user, readAgain };
}

it('a prune stays with the store it was opened for when the list comes in another order', async () => {
  const { user, readAgain } = await openPrune();
  stores('pbs-attic', 'pbs-home');
  await readAgain();
  const now = within(screen.getByRole('dialog')).getByRole('button', { name: /Prune now/ });
  await waitFor(() => expect(now).toBeEnabled());
  await user.click(now);
  await waitFor(() => expect(api.stageBackupPrune).toHaveBeenCalledTimes(1));
  expect(api.stageBackupPrune.mock.calls[0]![1]).toMatchObject({ node: 'pve1', storage: 'pbs-home' });
});

it('the prune dialog closes when its store is gone, and prunes nothing on the next one', async () => {
  const { readAgain } = await openPrune();
  stores('pbs-attic');
  await readAgain();
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  expect(api.stageBackupPrune).not.toHaveBeenCalled();
});
