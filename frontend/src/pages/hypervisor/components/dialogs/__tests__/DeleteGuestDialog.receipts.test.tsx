// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The deletion dialog printed "Requests recorded... accepted does not mean deleted" over every answer, with the raw
 * status word behind the VMID, so a deletion Proxmox refused read as accepted and nobody saw why it was refused.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosHeaders } from 'axios';
import { DeleteGuestDialog } from '../DeleteGuestDialog';
import { hypervisorApi } from '@/lib/api';
import { useUIStore } from '@/stores';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', () => ({ hypervisorApi: { getVMConfig: vi.fn(), deleteVM: vi.fn(), bulkAction: vi.fn() } }));
const changes = vi.hoisted(() => ({ listChangesForGateway: vi.fn() }));
vi.mock('@/lib/api/pendingChanges', () => changes);
const ok = <T,>(data: T) => ({ data, status: 202, statusText: 'Accepted', headers: {}, config: { headers: new AxiosHeaders() } }) as never;
const target = (vmid: number) => ({ node: 'pve1', vm_type: 'qemu', vmid });

beforeEach(() => {
  vi.resetAllMocks();
  useUIStore.setState({ readOnlyMode: false });
  vi.mocked(hypervisorApi.getVMConfig).mockResolvedValue(ok({ digest: 'a'.repeat(40), name: 'reviewed-guest' }));
});
async function submit(targets: ReturnType<typeof target>[]) {
  const user = userEvent.setup();
  renderWithProviders(<DeleteGuestDialog controllerId="controller" targets={targets} onClose={vi.fn()} />);
  await screen.findAllByText(/reviewed-guest/);
  await user.type(screen.getByRole('textbox'), 'DELETE');
  await user.click(screen.getByRole('button', { name: 'Submit deletion' }));
}

it('a refused deletion gives the reason and is not called accepted', async () => {
  vi.mocked(hypervisorApi.deleteVM).mockResolvedValue(ok({ action: 'destroy', vmid: 101, request_id: 'r1', change_id: 'chg-1', status: 'failed', failure_reason: 'VM 101 is running', message: '', upid: null }));
  await submit([target(101)]);
  expect(await screen.findByText('VM 101 is running')).toBeInTheDocument();
  expect(screen.getByText('This change failed.')).toBeInTheDocument();
  expect(screen.queryByText(/accepted does not mean deleted/)).not.toBeInTheDocument();
  // Nothing is left to cancel.
  expect(screen.queryByRole('button', { name: 'Cancel' })).not.toBeInTheDocument();
  expect(screen.getAllByRole('button', { name: 'Close' }).length).toBeGreaterThan(0);
});

it('a bulk deletion tells the accepted, the refused and the waiting guests apart', async () => {
  vi.mocked(hypervisorApi.bulkAction).mockResolvedValue(ok([
    { vmid: 101, node: 'pve1', success: true, status: 'applied', change_id: 'chg-1', request_id: 'r1' },
    { vmid: 102, node: 'pve1', success: false, status: 'failed', change_id: 'chg-2', request_id: 'r2', error: '' },
    { vmid: 103, node: 'pve1', success: false, status: 'pending', change_id: 'chg-3', request_id: 'r3', error: '' },
    { vmid: 104, node: 'pve1', success: false, request_id: 'r4', error: 'The review expired' },
  ]));
  // The bulk answer has no reason; the change itself has it.
  changes.listChangesForGateway.mockResolvedValue([{ id: 'chg-2', failure_reason: 'Cannot remove a protected VM' }]);
  await submit([101, 102, 103, 104].map(target));
  const line = async (vmid: number) => (await screen.findByText(new RegExp(`^VM ${vmid}\\b`), { selector: '[data-receipt] *' })).closest('[data-receipt]') as HTMLElement;
  expect(within(await line(101)).getByText(/Accepted by Proxmox/)).toBeInTheDocument();
  expect(await within(await line(102)).findByText('Cannot remove a protected VM')).toBeInTheDocument();
  expect(within(await line(103)).getByText(/Waits in Pending changes/)).toBeInTheDocument();
  expect(within(await line(104)).getByText('The review expired')).toBeInTheDocument();
  expect(screen.queryByText(/\bapplied\b|\bpending\b/)).not.toBeInTheDocument();
});
