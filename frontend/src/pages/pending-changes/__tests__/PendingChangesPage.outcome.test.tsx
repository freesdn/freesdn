// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the drawer says about a change and this page left out: the disks a new TrueNAS pool erases, how the Proxmox
 * task of an "applied" change ended, and the server's note on a change it could not check afterwards.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import PendingChangesPage from '../PendingChangesPage';
import { discardPendingChange } from '@/lib/api';
import { controllersApi } from '@/lib/api/controllers';
import { gatewayVpnApi } from '@/lib/api/gatewayVpn';
import { listDeviceChanges } from '@/lib/api/pendingChanges';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => ({
  ...(await vi.importActual<typeof import('@/lib/api')>('@/lib/api')),
  discardPendingChange: vi.fn(),
}));
vi.mock('@/lib/api/controllers', () => ({ controllersApi: { getAll: vi.fn() } }));
vi.mock('@/lib/api/gateway', () => ({
  gatewayApi: { getAll: vi.fn().mockResolvedValue({ data: { items: [{ id: 'm1', name: 'Edge router', vendor: 'mikrotik' }], total: 1 } }) },
}));
vi.mock('@/lib/api/gatewayVpn', () => ({
  gatewayVpnApi: { listPendingChanges: vi.fn(), discardChange: vi.fn(), applyChange: vi.fn() },
}));
vi.mock('@/lib/api/pendingChanges', async () => ({
  ...(await vi.importActual<typeof import('@/lib/api/pendingChanges')>('@/lib/api/pendingChanges')),
  listDeviceChanges: vi.fn(),
}));

const queue = vi.mocked(listDeviceChanges);
const apply = vi.mocked(gatewayVpnApi.applyChange);
const row = (id: string, feature: string, over: Record<string, unknown> = {}) => ({
  id, controller_id: 'x1', site_id: 's1', omada_site_id: null, feature, operation: 'create', status: 'pending',
  target_id: null, payload: {}, notes: null, created_at: '2026-12-26T08:00:00Z', failure_reason: null, ...over,
});
const task = (status: string, detail: string | null = null) => ({
  id: 'UPID:pve1:0001:qmstart:104:root@pam:', node: 'pve1', status, detail, checked_at: '2026-12-26T08:01:00Z',
});
/** The server answers each status on its own. */
const answer = (...rows: { status: string }[]) => queue.mockImplementation(((_v: string, _id: string, params: { status: string }) =>
  Promise.resolve({ data: rows.filter((r) => r.status === params.status) })) as never);
const open = (controller: string, status = 'pending') => {
  // The page keeps the filter it was left on.
  const user = userEvent.setup();
  renderWithProviders(<PendingChangesPage />, { initialPath: `/gateway/pending?controller=${controller}` });
  return {
    user,
    pick: async (name: string) => {
      if (status === name) return;
      await user.click(await screen.findByRole('combobox', { name: 'Status' }));
      await user.click(await screen.findByRole('option', { name }));
    },
  };
};

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  vi.mocked(controllersApi.getAll).mockResolvedValue({ data: { items: [
    { id: 't1', name: 'Backup NAS', controller_type: 'truenas' },
    { id: 'x1', name: 'Lab Proxmox', controller_type: 'proxmox' },
  ] } } as never);
  vi.mocked(discardPendingChange).mockResolvedValue({ data: {} } as never);
});

it('names the disks a new TrueNAS pool erases before it is applied', async () => {
  answer(row('p1', 'storage.pool', { target_id: 'tank', payload: { name: 'tank', layout: 'mirror', disks: ['sda', 'sdb'] } }));
  const { user } = open('t1');
  await user.click(await screen.findByRole('button', { name: /^Apply / }));
  const dialog = await screen.findByRole('alertdialog');
  expect(within(dialog).getByText(/all data on these disks is erased/)).toHaveTextContent('sda, sdb');
});

it('says that Proxmox accepted the request, not that the change is applied', async () => {
  answer(row('v1', 'proxmox.vm.start', { target_id: '104' }));
  apply.mockResolvedValue({ data: row('v1', 'proxmox.vm.start', { status: 'applied', provider_task: task('pending') }) } as never);
  const { user } = open('x1');
  await user.click(await screen.findByRole('button', { name: /^Apply / }));
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Apply' }));
  expect(await screen.findByText('Request accepted')).toBeInTheDocument();
  expect(screen.getByText(/Lab Proxmox accepted the request/)).toBeInTheDocument();
  expect(screen.queryByText('Change applied')).not.toBeInTheDocument();
});

it('shows how the Proxmox task of an applied change ended', async () => {
  answer(
    row('v1', 'proxmox.vm.start', { status: 'applied', provider_task: task('failed') }),
    row('v2', 'proxmox.vm.stop', { status: 'applied', provider_task: task('running') }),
  );
  const { pick } = open('x1');
  await pick('Applied');
  expect(await screen.findByText('Failed on Proxmox. Check what it changed.')).toBeInTheDocument();
  expect(screen.getByText('Running on Proxmox')).toBeInTheDocument();
  // Only the filter still reads "Applied".
  expect(within(screen.getByRole('table')).queryByText('Applied')).not.toBeInTheDocument();
});

it('lists a change whose Proxmox result is not known under "Needs verification", and lets it be resolved', async () => {
  answer(
    row('v1', 'proxmox.vm.reboot', { status: 'applied', provider_task: task('unknown', 'observation_unavailable') }),
    row('v2', 'proxmox.vm.start', { status: 'applied', provider_task: task('succeeded') }),
  );
  const { user, pick } = open('x1');
  await pick('Needs verification');
  expect(await screen.findByText('proxmox.vm.reboot')).toBeInTheDocument();
  expect(screen.getByText('Result not known')).toBeInTheDocument();
  expect(screen.queryByText('proxmox.vm.start')).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /^Mark as resolved: / }));
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Mark as resolved' }));
  await waitFor(() => expect(discardPendingChange).toHaveBeenCalledWith('v1', { force: true }));
});

it('passes on what the server could not check after it applied the change', async () => {
  const note = 'FreeSDN could not look at the rule afterwards: check on the router that it is there.';
  const done = row('r1', 'mikrotik.firewall.rule', { status: 'applied', applied_response: { data: {}, message: note } });
  answer(row('r1', 'mikrotik.firewall.rule'), done);
  apply.mockResolvedValue({ data: done } as never);
  const { user, pick } = open('m1');
  await user.click(await screen.findByRole('button', { name: /^Apply / }));
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Apply' }));
  expect(await screen.findByText(note)).toBeInTheDocument();
  await pick('Applied');
  expect(await within(await screen.findByRole('table')).findByText(note)).toBeInTheDocument();
});
