// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Proxmox takes a guest name (a VM's name, a container's hostname) only in its dns-name format, and FreeSDN passes the
 * name through. Until 2026-12-08 "web server 1" was staged from the create, clone and deploy dialogs and failed only
 * when Proxmox ran it. They check the name now, send it trimmed, and say what Proxmox takes.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosHeaders } from 'axios';
import { hypervisorApi } from '@/lib/api';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import { guestNameOk } from '../helpers';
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

it('takes only a name Proxmox takes', () => {
  for (const good of ['web-1', 'web1.example.com', 'a', 'DB01', '1web']) expect(guestNameOk(good), good).toBe(true);
  for (const bad of ['web server 1', '-web', 'web-', 'web_1', 'web..1', '.web', '', 'a'.repeat(129)]) expect(guestNameOk(bad), bad).toBe(false);
});

it('deploy from template refuses a name with a space and sends a good one trimmed', async () => {
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  renderWithProviders(<TemplatesTab controllerId="c1" nodes={[]} queryClient={queryClient} />, { queryClient });
  await user.click(await screen.findByRole('button', { name: /Deploy/ }));
  const dialog = await screen.findByRole('dialog');
  const name = within(dialog).getByLabelText('Name');
  const deploy = within(dialog).getByRole('button', { name: 'Deploy' });
  await waitFor(() => expect(deploy).toBeEnabled());
  await user.type(name, 'web server 1');
  expect(deploy).toBeDisabled();
  expect(name).toHaveAttribute('aria-invalid', 'true');
  expect(within(dialog).getByText(/letters, digits and hyphens/)).toBeInTheDocument();
  await user.clear(name);
  await user.type(name, ' web-1 ');
  await user.click(deploy);
  await waitFor(() => expect(hypervisorApi.cloneVM).toHaveBeenCalledWith('c1', 'pve1', 'qemu', 9000, expect.objectContaining({ name: 'web-1' })));
});
