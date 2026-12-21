// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A reviewed Proxmox write the server refuses outright (409 while another operation is unresolved, 403 in read-only
 * mode) says why. The cluster, storage, firewall, backup job and task stop dialogs showed the server's reason; until
 * 2026-12-08 the certificate, create guest and delete guest dialogs showed only "the outcome needs review", so a
 * write held by an unresolved node reboot gave no hint of the hold.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError, AxiosHeaders, type AxiosResponse } from 'axios';
import { DeleteGuestDialog } from '../DeleteGuestDialog';
import { CertificateOperationDialog } from '../CertificateOperationDialog';
import { hypervisorApi } from '@/lib/api';
import { useUIStore } from '@/stores';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', () => ({ hypervisorApi: { getVMConfig: vi.fn(), deleteVM: vi.fn(), bulkAction: vi.fn(), reviewCertificate: vi.fn(), deleteCustomCertificate: vi.fn() } }));
const ok = <T,>(data: T) => ({ data, status: 202, statusText: 'Accepted', headers: {}, config: { headers: new AxiosHeaders() } });
const REASON = 'A cluster or guest operation is active or unresolved; inspect Pending Changes';
const refused = () => {
  const config = { headers: new AxiosHeaders() };
  const response = { data: { detail: REASON }, status: 409, statusText: 'Conflict', headers: {}, config } as AxiosResponse;
  return new AxiosError('Request failed with status code 409', 'ERR_BAD_REQUEST', config, null, response);
};

beforeEach(() => {
  vi.resetAllMocks();
  useUIStore.setState({ readOnlyMode: false });
});

it('the delete guest dialog shows why the server refused the write', async () => {
  vi.mocked(hypervisorApi.getVMConfig).mockResolvedValue(ok({ digest: 'a'.repeat(40), name: 'reviewed-guest' }));
  vi.mocked(hypervisorApi.deleteVM).mockRejectedValue(refused());
  const user = userEvent.setup();
  renderWithProviders(<DeleteGuestDialog controllerId="controller" targets={[{ node: 'pve1', vm_type: 'qemu', vmid: 101 }]} onClose={vi.fn()} />);
  await screen.findAllByText(/reviewed-guest/);
  await user.type(screen.getByRole('textbox'), 'DELETE');
  await user.click(screen.getByRole('button', { name: 'Submit deletion' }));
  expect(await screen.findByText(REASON)).toBeInTheDocument();
});

it('the certificate dialog shows why the server refused the write', async () => {
  vi.mocked(hypervisorApi.reviewCertificate).mockResolvedValue(ok({ expected_digest: 'a'.repeat(64), snapshot: { action: 'delete' as const, node: 'pve1', endpoint_node: 'pve1', overwrite: false, restart: false, acme_force: false, expected_domains: [], inventory: {}, candidate: null } }));
  vi.mocked(hypervisorApi.deleteCustomCertificate).mockRejectedValue(refused());
  const user = userEvent.setup();
  renderWithProviders(<CertificateOperationDialog controllerId="controller" node="pve1" action="delete" onClose={vi.fn()} onTracked={vi.fn()} />);
  await user.click(screen.getByRole('button', { name: 'Validate and review' }));
  await user.type(await screen.findByLabelText('Type the exact node to confirm: pve1'), 'pve1');
  await user.click(screen.getByRole('button', { name: 'Submit reviewed certificate change' }));
  await waitFor(() => expect(hypervisorApi.deleteCustomCertificate).toHaveBeenCalledTimes(1));
  expect(await screen.findByText(REASON)).toBeInTheDocument();
});
