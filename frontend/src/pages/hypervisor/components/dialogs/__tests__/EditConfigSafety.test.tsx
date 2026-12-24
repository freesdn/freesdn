// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosHeaders } from 'axios';
import { EditConfigDialog } from '../EditConfigDialog';
import { hypervisorApi, type HypervisorVM } from '@/lib/api';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';

const { toast } = vi.hoisted(() => ({ toast: vi.fn() }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));
vi.mock('@/lib/api', () => ({ hypervisorApi: { getVMConfig: vi.fn(), updateConfig: vi.fn(), getGuestAgentInfo: vi.fn() } }));
const ok = <T,>(data: T) => ({ data, status: 200, statusText: 'OK', headers: {}, config: { headers: new AxiosHeaders() } });
const vm: HypervisorVM = {
  id: null, vmid: 101, name: 'guest', node: 'pve1', vm_type: 'lxc', status: 'stopped',
  cpu_cores: 2, cpu_usage: 0, cpu_percent: 0, memory_mb: 512, memory_used_mb: 0, memory_percent: 0,
  disk_gb: 32, disk_used_gb: 0, disk_percent: 0, ip_address: null, net_in: 0, net_out: 0,
  uptime: 0, tags: [], template: false, ha_state: null, lock: null, os_type: null,
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(hypervisorApi.updateConfig).mockReset();
  vi.mocked(hypervisorApi.getVMConfig).mockResolvedValue(ok({ digest: 'a'.repeat(40), cores: 2, memory: 512, rootfs: 'local:disk,size=32G' }));
});

async function openConfig() {
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  queryClient.setDefaultOptions({ mutations: { retry: 2, retryDelay: 0 } });
  const onTracked = vi.fn();
  renderWithProviders(<EditConfigDialog open onClose={() => {}} controllerId="controller" vm={vm} onTracked={onTracked} />, { queryClient });
  const cores = await screen.findByRole('spinbutton', { name: /cpu cores/i });
  await user.clear(cores);
  await user.type(cores, '4');
  return { user, queryClient, cores, onTracked };
}

describe('configuration review safety', () => {
  it('preserves the review across query refresh and retries; refuses a changed submitted intent', async () => {
    vi.mocked(hypervisorApi.updateConfig).mockRejectedValue(new Error('Response lost'));
    const { user, queryClient, cores, onTracked } = await openConfig();
    expect(screen.queryByRole('spinbutton', { name: /balloon/i })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /save/i }));
    await screen.findByText('Response lost');
    expect(hypervisorApi.updateConfig).toHaveBeenCalledTimes(1);
    expect(onTracked).toHaveBeenCalled();
    const first = vi.mocked(hypervisorApi.updateConfig).mock.calls[0][4];
    expect(first).toEqual({ cores: 4, request_id: expect.any(String), expected_digest: 'a'.repeat(40) });
    vi.mocked(hypervisorApi.getVMConfig).mockResolvedValue(ok({ digest: 'b'.repeat(40), cores: 4, memory: 512 }));
    await queryClient.invalidateQueries({ queryKey: ['hypervisor'] });
    expect(hypervisorApi.getVMConfig).toHaveBeenCalledTimes(1);
    await user.click(screen.getByRole('button', { name: /save/i }));
    await waitFor(() => expect(hypervisorApi.updateConfig).toHaveBeenCalledTimes(2));
    expect(vi.mocked(hypervisorApi.updateConfig).mock.calls[1][4]).toEqual(first);
    await screen.findByText('Response lost');
    await user.clear(cores);
    await user.type(cores, '8');
    await user.click(screen.getByRole('button', { name: /save/i }));
    await screen.findByText(/This request has already been submitted/);
    expect(hypervisorApi.updateConfig).toHaveBeenCalledTimes(2);
  });

  it('says restart required when the provider saved but has not activated the configuration', async () => {
    vi.mocked(hypervisorApi.updateConfig).mockResolvedValue(ok({ action: 'config', vmid: 101, request_id: crypto.randomUUID(), status: 'applied', change_id: 'change', provider_task: { status: 'pending', detail: 'configuration_pending_restart' }, message: 'Accepted', upid: null }));
    const { user } = await openConfig();
    await user.click(screen.getByRole('button', { name: /save/i }));
    await waitFor(() => expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Configuration saved; restart is still required' })));
  });

  it('disables writes if the provider did not supply a review digest', async () => {
    vi.mocked(hypervisorApi.getVMConfig).mockResolvedValue(ok({ cores: 2, memory: 512 }));
    await openConfig();
    expect(screen.getByRole('button', { name: /save/i })).toBeDisabled();
    expect(hypervisorApi.updateConfig).not.toHaveBeenCalled();
  });

  // Proxmox answers with the settings that are set. The dialog filled the others in and sent its own values as changes.
  async function openUnset(vm_type: 'qemu' | 'lxc') {
    vi.mocked(hypervisorApi.getVMConfig).mockResolvedValue(ok({ digest: 'a'.repeat(40), sockets: 2, memory: '2048' }));
    vi.mocked(hypervisorApi.updateConfig).mockRejectedValue(new Error('Response lost'));
    const user = userEvent.setup();
    renderWithProviders(<EditConfigDialog open onClose={() => {}} controllerId="controller" vm={{ ...vm, vm_type, cpu_cores: 8 }} onTracked={vi.fn()} />);
    const cores = await screen.findByRole('spinbutton', { name: /cpu cores/i });
    const save = async () => {
      await user.click(screen.getByRole('button', { name: /save/i }));
      await waitFor(() => expect(hypervisorApi.updateConfig).toHaveBeenCalledTimes(1));
      const { request_id: _id, expected_digest: _digest, ...change } = vi.mocked(hypervisorApi.updateConfig).mock.calls[0][4] as Record<string, unknown>;
      return change;
    };
    return { user, cores, save };
  }

  it('leaves the cores of a container without a limit alone when only its description changes', async () => {
    const { user, cores, save } = await openUnset('lxc');
    expect(cores).toHaveValue(null);
    expect(screen.getByText(/may use all cores of the node/)).toBeInTheDocument();
    await user.type(screen.getByLabelText('Description'), 'Mail relay');
    expect(await save()).toEqual({ description: 'Mail relay' });
  });

  it('shows the 1 core per socket of a VM without a core count, not the total of its sockets', async () => {
    const { user, cores, save } = await openUnset('qemu');
    expect(cores).toHaveValue(1);
    await user.type(screen.getByLabelText('Description'), 'Mail relay');
    expect(await save()).toEqual({ description: 'Mail relay' });
  });

  it('shows a balloon that is not set as empty, and can turn it off', async () => {
    const { user, save } = await openUnset('qemu');
    const balloon = screen.getByRole('spinbutton', { name: /balloon/i });
    expect(balloon).toHaveValue(null);
    await user.type(balloon, '0');
    expect(await save()).toEqual({ balloon: 0 });
  });

  it('refuses to empty a balloon that is set, which the server cannot unset', async () => {
    vi.mocked(hypervisorApi.getVMConfig).mockResolvedValue(ok({ digest: 'a'.repeat(40), cores: 2, memory: 2048, balloon: 1024 }));
    const user = userEvent.setup();
    renderWithProviders(<EditConfigDialog open onClose={() => {}} controllerId="controller" vm={{ ...vm, vm_type: 'qemu' }} onTracked={vi.fn()} />);
    const balloon = await screen.findByRole('spinbutton', { name: /balloon/i });
    await user.clear(balloon);
    await user.click(screen.getByRole('button', { name: /save/i }));
    await waitFor(() => expect(balloon).toBeInvalid());
    expect(hypervisorApi.updateConfig).not.toHaveBeenCalled();
  });

  const refused = (message: string, type?: string) =>
    Object.assign(new Error('502'), { isAxiosError: true, response: { status: 502, data: { error: { code: 502, message, type } } } });
  async function openAgentTab() {
    const user = userEvent.setup();
    renderWithProviders(<EditConfigDialog open onClose={() => {}} controllerId="controller" vm={{ ...vm, vm_type: 'qemu', status: 'running' }} onTracked={vi.fn()} />);
    await user.click(await screen.findByRole('tab', { name: 'Guest agent' }));
    return user;
  }

  // The server names the two states of a VM that are no failure (hypervisor/api.py, GuestAgentReadError).
  it.each([
    ['guest_agent_not_running', 'The QEMU guest agent is not running in this VM.', /Install qemu-guest-agent inside the VM/],
    ['guest_agent_not_enabled', "The QEMU guest agent is off in this VM's options.", /switched off in this VM's options/],
  ])('says how to get the guest agent, not to try again (%s)', async (type, message, hint) => {
    vi.mocked(hypervisorApi.getGuestAgentInfo).mockRejectedValue(refused(message, type));
    await openAgentTab();
    expect(await screen.findByText(hint)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /try again|retry/i })).not.toBeInTheDocument();
  });

  it('shows any other failure of the guest agent as a failure, and reads it again when asked', async () => {
    vi.mocked(hypervisorApi.getGuestAgentInfo)
      .mockRejectedValueOnce(refused('The controller did not answer in time.'))
      .mockResolvedValue(ok({ hostname: 'guest-one', os_type: 'linux', os_version: '', interfaces: [] }) as never);
    const user = await openAgentTab();
    const again = await screen.findByRole('button', { name: /try again|retry/i });
    expect(screen.queryByText(/qemu-guest-agent/)).not.toBeInTheDocument();
    await user.click(again);
    expect(await screen.findByText('guest-one')).toBeInTheDocument();
  });
});
