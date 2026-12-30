// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Deploying a template is answered 202 with a receipt, and the receipt can say "failed" (Proxmox or FreeSDN's own
 * check refused it) or "pending" (it waits in Pending changes). Until 2026-12-22 the page said "Deployment started"
 * and closed for any 202, and each click carried a new request id, so a second try staged a second clone.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosHeaders } from 'axios';
import { hypervisorApi } from '@/lib/api';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import { TemplatesTab } from '../TemplatesTab';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, hypervisorApi: { getAllVMs: vi.fn(), getNextVMID: vi.fn(), cloneVM: vi.fn() } };
});
const ok = <T,>(data: T) => ({ data, status: 200, statusText: 'OK', headers: {}, config: { headers: new AxiosHeaders() } });
const receipt = (status: string, failure_reason: string | null = null) =>
  ok({ action: 'clone', change_id: 'change-1', request_id: 'r', status, failure_reason, message: '', upid: null, vmid: 9000 }) as never;

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(hypervisorApi.getAllVMs).mockImplementation(async (_c: string, type?: string) =>
    ok(type === 'qemu' ? [{ vmid: 9000, name: 'debian-tpl', node: 'pve1', vm_type: 'qemu', template: 1, status: 'stopped', tags: [] }] : []) as never);
  vi.mocked(hypervisorApi.getNextVMID).mockResolvedValue(ok({ vmid: 104 }) as never);
});

async function openDeploy() {
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  renderWithProviders(<TemplatesTab controllerId="c1" nodes={[]} queryClient={queryClient} />, { queryClient });
  await user.click(await screen.findByRole('button', { name: /Deploy/ }));
  const dialog = await screen.findByRole('dialog');
  const deploy = within(dialog).getByRole('button', { name: 'Deploy' });
  await waitFor(() => expect(deploy).toBeEnabled());
  return { user, dialog, deploy };
}
const requestId = (call: number) => (vi.mocked(hypervisorApi.cloneVM).mock.calls[call][4] as { request_id?: string }).request_id;

it('a refused deployment is not "started": the dialog stays open with the reason, and a retry reuses the request', async () => {
  vi.mocked(hypervisorApi.cloneVM).mockResolvedValue(receipt('failed', 'VM 104 already exists on node pve1'));
  const { user, dialog, deploy } = await openDeploy();
  await user.click(deploy);
  expect(await within(dialog).findByText('VM 104 already exists on node pve1')).toBeInTheDocument();
  expect(screen.queryByText('Deployment started')).not.toBeInTheDocument();
  expect(screen.getByRole('dialog')).toBeInTheDocument();

  await waitFor(() => expect(deploy).toBeEnabled());
  await user.click(deploy);
  await waitFor(() => expect(hypervisorApi.cloneVM).toHaveBeenCalledTimes(2));
  expect(requestId(0)).toBeTruthy();
  expect(requestId(1)).toBe(requestId(0));

  // Another VMID is another request: the refused one must not answer for it.
  await user.type(within(dialog).getByLabelText('New VMID'), '205');
  await waitFor(() => expect(deploy).toBeEnabled());
  await user.click(deploy);
  await waitFor(() => expect(hypervisorApi.cloneVM).toHaveBeenCalledTimes(3));
  expect(requestId(2)).not.toBe(requestId(0));
});

it('a deployment that only waits in Pending changes is not "started" either', async () => {
  vi.mocked(hypervisorApi.cloneVM).mockResolvedValue(receipt('pending'));
  const { user, dialog, deploy } = await openDeploy();
  await user.click(deploy);
  expect(await within(dialog).findByText(/waits in Pending changes/)).toBeInTheDocument();
  expect(screen.queryByText('Deployment started')).not.toBeInTheDocument();
});

it('an applied deployment closes the dialog and says it started', async () => {
  vi.mocked(hypervisorApi.cloneVM).mockResolvedValue(receipt('applied'));
  const { user, deploy } = await openDeploy();
  await user.click(deploy);
  expect(await screen.findByText('Deployment started')).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
});

it('names the template also when the dialog was closed before the answer came', async () => {
  let answer = (_receipt: never) => {};
  vi.mocked(hypervisorApi.cloneVM).mockReturnValue(new Promise((resolve) => { answer = resolve; }));
  const { user, dialog, deploy } = await openDeploy();
  await user.click(deploy);
  await waitFor(() => expect(hypervisorApi.cloneVM).toHaveBeenCalled());
  await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  answer(receipt('applied'));
  expect(await screen.findByText('Cloning template debian-tpl')).toBeInTheDocument();
});
