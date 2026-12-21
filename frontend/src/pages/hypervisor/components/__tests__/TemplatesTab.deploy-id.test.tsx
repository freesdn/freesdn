// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Deploy from template sent `parseInt(typed) || nextId || 0`: an ID below 100 (Proxmox refuses it) went out as typed,
 * and an empty field before the next free ID arrived sent 0. Until 2026-12-08 only Clone and Restore checked the
 * guest ID; Deploy now waits for a valid one too.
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

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(hypervisorApi.getAllVMs).mockImplementation(async (_c: string, type?: string) =>
    ok(type === 'qemu' ? [{ vmid: 9000, name: 'debian-tpl', node: 'pve1', vm_type: 'qemu', template: 1, status: 'stopped', tags: [] }] : []) as never);
  vi.mocked(hypervisorApi.getNextVMID).mockResolvedValue(ok({ vmid: 104 }) as never);
  vi.mocked(hypervisorApi.cloneVM).mockResolvedValue(ok({ status: 'accepted' }) as never);
});

it('refuses a guest ID below 100 and deploys with a valid one', async () => {
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  renderWithProviders(<TemplatesTab controllerId="c1" nodes={[]} queryClient={queryClient} />, { queryClient });
  await user.click(await screen.findByRole('button', { name: /Deploy/ }));
  const dialog = await screen.findByRole('dialog');
  const id = within(dialog).getByLabelText('New VMID');
  // Empty means the next free ID, shown as the placeholder.
  expect(await within(dialog).findByPlaceholderText('Next: 104')).toBe(id);
  const deploy = within(dialog).getByRole('button', { name: 'Deploy' });
  await waitFor(() => expect(deploy).toBeEnabled());

  await user.clear(id);
  await user.type(id, '99');
  expect(deploy).toBeDisabled();
  expect(id).toHaveAttribute('aria-invalid', 'true');

  await user.clear(id);
  await user.type(id, '120');
  await user.click(deploy);
  await waitFor(() => expect(hypervisorApi.cloneVM).toHaveBeenCalledWith('c1', 'pve1', 'qemu', 9000, expect.objectContaining({ newid: 120 })));
});
