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
import { BackupJobDialog } from '../BackupJobDialog';
import { StorageOperationDialog } from '../StorageOperationDialog';
import { TaskStopDialog } from '../TaskStopDialog';
import { hypervisorApi } from '@/lib/api';
import { useUIStore } from '@/stores';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', () => ({ hypervisorApi: { getVMConfig: vi.fn(), deleteVM: vi.fn(), bulkAction: vi.fn(), reviewCertificate: vi.fn(), deleteCustomCertificate: vi.fn(),
  reviewBackupJob: vi.fn(), reviewStorageOperation: vi.fn(), reviewTaskStop: vi.fn() } }));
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

// The review itself can be refused, too. Those dialogs said only that it failed, and the three with fields kept them
// locked: a wrong guest number or an unticked "replace" meant closing the dialog and entering everything again.
it('a refused backup schedule review says why and lets the settings be corrected', async () => {
  vi.mocked(hypervisorApi.reviewBackupJob).mockRejectedValue(refused());
  const user = userEvent.setup();
  renderWithProviders(<BackupJobDialog open controllerId="controller" nodes={[{ node: 'pve1' } as never]} onClose={vi.fn()} onTracked={vi.fn()} />);
  const guests = screen.getByLabelText('Guest IDs (comma-separated, no spaces)');
  await user.type(guests, '101,999');
  await user.click(screen.getByRole('button', { name: 'Review backup schedule' }));
  expect(await screen.findByText(REASON)).toBeInTheDocument();
  expect(guests).toBeEnabled();
  expect(guests).toHaveValue('101,999');
  await user.clear(guests);
  await user.type(guests, '101');
  await user.click(screen.getByRole('button', { name: 'Review backup schedule' }));
  await waitFor(() => expect(hypervisorApi.reviewBackupJob).toHaveBeenCalledTimes(2));
  const [first, second] = vi.mocked(hypervisorApi.reviewBackupJob).mock.calls.map((call) => call[1]);
  expect(second.settings?.vmid).toBe('101');
  expect(second.job_id).toBe(first.job_id);
});

it('a refused certificate review says why and keeps what was pasted, to correct', async () => {
  vi.mocked(hypervisorApi.reviewCertificate).mockRejectedValue(refused());
  const user = userEvent.setup();
  renderWithProviders(<CertificateOperationDialog controllerId="controller" node="pve1" action="upload" onClose={vi.fn()} onTracked={vi.fn()} />);
  const pasted = '-----BEGIN CERTIFICATE-----\ntest-certificate\n-----END CERTIFICATE-----';
  await user.click(document.getElementById('certificate-pem')!);
  await user.paste(pasted);
  await user.click(screen.getByRole('button', { name: 'Validate and review' }));
  expect(await screen.findByText(REASON)).toBeInTheDocument();
  expect(document.getElementById('certificate-pem')).toHaveValue(pasted);
  await user.click(document.getElementById('certificate-overwrite')!);
  await user.click(screen.getByRole('button', { name: 'Validate and review' }));
  await waitFor(() => expect(hypervisorApi.reviewCertificate).toHaveBeenCalledTimes(2));
  expect(vi.mocked(hypervisorApi.reviewCertificate).mock.calls[1][2]).toEqual(expect.objectContaining({ certificates: pasted, overwrite: true }));
});

it('a refused upload review says why and lets another file be picked', async () => {
  vi.mocked(hypervisorApi.reviewStorageOperation).mockRejectedValue(refused());
  const user = userEvent.setup();
  renderWithProviders(<StorageOperationDialog controllerId="controller" node="pve1" storage="local" action="upload" onClose={vi.fn()} onTracked={vi.fn()} />);
  await user.upload(screen.getByLabelText('File'), new File(['x'], 'first.iso'));
  await user.click(screen.getByRole('button', { name: 'Review storage state' }));
  expect(await screen.findByText(REASON)).toBeInTheDocument();
  await user.upload(screen.getByLabelText('File'), new File(['xy'], 'second.iso'));
  await user.click(screen.getByRole('button', { name: 'Review storage state' }));
  await waitFor(() => expect(hypervisorApi.reviewStorageOperation).toHaveBeenCalledTimes(2));
  expect(vi.mocked(hypervisorApi.reviewStorageOperation).mock.calls[1][3]).toEqual(expect.objectContaining({ filename: 'second.iso', size: 2 }));
});

it('a refused review of a task to stop says why', async () => {
  vi.mocked(hypervisorApi.reviewTaskStop).mockRejectedValue(refused());
  const user = userEvent.setup();
  renderWithProviders(<TaskStopDialog controllerId="controller" target={{ controllerId: 'controller', node: 'pve1', upid: 'UPID:pve1:00000001:00000002:00000003:vzdump:101:root@pam:' }} onClose={vi.fn()} onTracked={vi.fn()} />);
  await user.click(screen.getByRole('button', { name: 'Review running task' }));
  expect(await screen.findByText(REASON)).toBeInTheDocument();
});
