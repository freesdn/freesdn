// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the PBS tab says about backups it has, or has not, read. A protected backup was drawn as "Remove" in red and
 * counted in neither number; the cards said 0 while the list was loading, after its read failed and for a store the
 * tab cannot preview; and it claimed that only PBS stores can be pruned, while the Backup age tab prunes the others.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils';
import { PBSTab } from '../PBSTab';

const api = vi.hoisted(() => ({ getStorage: vi.fn(), getPrunePreview: vi.fn(), stageBackupPrune: vi.fn() }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, hypervisorApi: api };
});
const PBS = { storage: 'pbs1', storage_type: 'pbs', content: 'backup' };

beforeEach(() => {
  localStorage.clear();
  api.getStorage.mockReset().mockResolvedValue({ data: [PBS] });
  api.getPrunePreview.mockReset().mockResolvedValue({ data: [
    { vmid: 101, type: 'vm', mark: 'keep' }, { vmid: 102, type: 'vm', mark: 'remove' },
    { vmid: 103, type: 'vm', mark: 'protected' }, { vmid: 104, type: 'vm', mark: 'renamed' },
  ] });
});
const mount = () => renderWithProviders(<PBSTab controllerId="c1" nodes={[{ node: 'pve1' } as never]} />);
const card = (label: string) => screen.getAllByText(label).map((el) => el.nextElementSibling).find((el) => el?.className.includes('text-2xl'))!;

it('shows only the backups marked for removal as removed', async () => {
  mount();
  const row = async (vmid: string) => (await screen.findByText(vmid)).closest('tr')!;
  expect(within(await row('102')).getByText('Remove')).toBeInTheDocument();
  expect(within(await row('103')).getByText('Protected')).toBeInTheDocument();
  expect(within(await row('104')).getByText('Keep')).toBeInTheDocument();
  expect(card('Total backups')).toHaveTextContent('4');
  expect(card('Keep')).toHaveTextContent('3');
  expect(card('Remove')).toHaveTextContent('1');
});

it('gives no number while the list is on its way or after its read failed', async () => {
  let fail!: (reason: unknown) => void;
  api.getPrunePreview.mockReturnValue(new Promise((_, reject) => { fail = reject; }));
  mount();
  await waitFor(() => expect(api.getPrunePreview).toHaveBeenCalled());
  for (const label of ['Total backups', 'Keep', 'Remove']) expect(card(label)).toHaveTextContent(/^-$/);
  fail(new Error('Proxmox did not answer'));
  expect(await screen.findByText(/Failed to load prune preview/)).toBeInTheDocument();
  for (const label of ['Total backups', 'Keep', 'Remove']) expect(card(label)).toHaveTextContent(/^-$/);
});

it('does not say "no backup storage" before the stores were read, or when that read failed', async () => {
  let fail!: (reason: unknown) => void;
  api.getStorage.mockReturnValue(new Promise((_, reject) => { fail = reject; }));
  mount();
  expect(screen.queryByText('No backup storage found')).not.toBeInTheDocument();
  fail(new Error('Proxmox did not answer'));
  expect(await screen.findByText(/Failed to load storage pools/)).toBeInTheDocument();
  expect(screen.queryByText('No backup storage found')).not.toBeInTheDocument();
});

it('sends the operator to the Backup age tab for a store that is not PBS', async () => {
  api.getStorage.mockResolvedValue({ data: [{ storage: 'nas', storage_type: 'nfs', content: 'backup' }] });
  mount();
  expect(await screen.findByText(/Backup age tab/)).toBeInTheDocument();
  expect(screen.queryByText(/Only Proxmox Backup Server/)).not.toBeInTheDocument();
  expect(card('Total backups')).toHaveTextContent(/^-$/);
});

it('follows to a store the next node has, instead of calling the picked one "not PBS"', async () => {
  const user = userEvent.setup();
  api.getStorage.mockImplementation(async (_controller: string, node: string) => ({ data: node === 'pve1'
    ? [PBS, { storage: 'pbs2', storage_type: 'pbs', content: 'backup' }] : [PBS] }));
  renderWithProviders(<PBSTab controllerId="c1" nodes={[{ node: 'pve1' } as never, { node: 'pve2' } as never]} />);
  expect(await screen.findByText('102')).toBeInTheDocument();
  await user.click(screen.getAllByRole('combobox')[1]);
  await user.click(await screen.findByRole('option', { name: 'pbs2 (pbs)' }));
  await waitFor(() => expect(api.getPrunePreview).toHaveBeenCalledWith('c1', 'pve1', 'pbs2', undefined));
  await user.click(screen.getAllByRole('combobox')[0]);
  await user.click(await screen.findByRole('option', { name: 'pve2' }));
  await waitFor(() => expect(api.getPrunePreview).toHaveBeenCalledWith('c1', 'pve2', 'pbs1', undefined));
  expect(screen.queryByText('Not a Proxmox Backup Server storage')).not.toBeInTheDocument();
});
