// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Two tabs draw their dialogs themselves, below a return that a failed refresh reached first. The MikroTik System
 * tab asks again every 30 seconds: one answer that failed closed the dialog somebody was typing in, and it came back
 * with the next good one. The proof is the same input element, not one drawn again.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { act, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { hypervisorApi, mikrotikApi } from '@/lib/api';
import { MikroTikSystemTab } from '@/pages/firewall/mikrotik-tabs/MikroTikSystemTab';
import { TemplatesTab } from '@/pages/hypervisor/components/TemplatesTab';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  hypervisorApi: { getAllVMs: vi.fn(), getNextVMID: vi.fn(), cloneVM: vi.fn() },
  mikrotikApi: { getSystemInfo: vi.fn(), stageIdentityUpdate: vi.fn(), stageNtpUpdate: vi.fn() },
}));

const NOTE = /^Could not refresh\./;
beforeEach(() => { vi.resetAllMocks(); });

it('MikroTik System: a failed poll leaves the name dialog open', async () => {
  vi.mocked(mikrotikApi.getSystemInfo).mockResolvedValue({ data: { identity: { name: 'edge-1' }, resource: {}, routerboard: {}, clock: {}, health: [] } } as never);
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  renderWithProviders(<MikroTikSystemTab controllerId="c1" isActive />, { queryClient });
  await user.click(await screen.findByRole('button', { name: /edit (name|identity)/i }));
  const field = (await screen.findByRole('dialog')).querySelector('input') as HTMLInputElement;
  await user.clear(field);
  await user.type(field, 'edge-2');

  vi.mocked(mikrotikApi.getSystemInfo).mockRejectedValue(new Error('x'));
  await act(async () => { await queryClient.refetchQueries(); });
  await screen.findByText(NOTE);
  expect(document.contains(field)).toBe(true);
  expect(field).toHaveValue('edge-2');
});

it('Proxmox templates: a failed refresh leaves the deploy dialog open', async () => {
  const answer = async (_c: string, type?: string) =>
    ({ data: type === 'qemu' ? [{ vmid: 9000, name: 'debian-tpl', node: 'pve1', vm_type: 'qemu', template: 1, status: 'stopped', tags: [] }] : [] }) as never;
  vi.mocked(hypervisorApi.getAllVMs).mockImplementation(answer);
  vi.mocked(hypervisorApi.getNextVMID).mockResolvedValue({ data: { vmid: 104 } } as never);
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  renderWithProviders(<TemplatesTab controllerId="c1" nodes={[]} queryClient={queryClient} />, { queryClient });
  await user.click(await screen.findByRole('button', { name: /Deploy/ }));
  await screen.findByRole('dialog');
  const field = screen.getByLabelText('New VMID');
  await user.clear(field);
  await user.type(field, '120');

  // Only the containers fail: the templates of the virtual machines are still there.
  vi.mocked(hypervisorApi.getAllVMs).mockImplementation(async (c: string, type?: string) => {
    if (type === 'lxc') throw new Error('x');
    return answer(c, type);
  });
  await act(async () => { await queryClient.refetchQueries(); });
  await screen.findByText(NOTE);
  expect(document.contains(field)).toBe(true);
  expect(field).toHaveValue(120);
});
