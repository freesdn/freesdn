// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Emptying a pre-filled cloud-init field removes it. Since 5a5e23994 the server turns an empty value into Proxmox
 * `delete=` and keeps a field that is left out; until 2026-12-08 the drawer left an emptied user, nameserver or search
 * domain out, so the old value stayed while it said saved. A field the read did not show is still left out, and the
 * password, SSH keys and IP config (never pre-filled) still mean "keep" when empty.
 */
import { describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { GuestDetailDrawer } from '../GuestDetailDrawer';
import { clearableCloudInit } from '../helpers';
import { hypervisorApi, type HypervisorVM } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', () => ({ hypervisorApi: { getCloudInit: vi.fn(), updateCloudInit: vi.fn() } }));
vi.mock('../FirewallPanel', () => ({ FirewallPanel: () => null }));

const vm: HypervisorVM = {
  id: null, vmid: 104, name: 'db-01', node: 'pve1', vm_type: 'qemu', status: 'running',
  cpu_cores: 2, cpu_usage: 0, cpu_percent: 5, memory_mb: 2048, memory_used_mb: 1024,
  memory_percent: 50, disk_gb: 32, disk_used_gb: 8, disk_percent: 25, ip_address: null,
  net_in: 0, net_out: 0, uptime: 3600, tags: [], template: false, ha_state: null, lock: null,
  os_type: null,
};

describe('cloud-init clearing', () => {
  it('sends an emptied pre-filled field as empty, and keeps the rest', async () => {
    vi.mocked(hypervisorApi.getCloudInit).mockResolvedValue({ data: { ciuser: 'ubuntu', nameserver: '192.0.2.53', searchdomain: 'example.test' } } as never);
    vi.mocked(hypervisorApi.updateCloudInit).mockResolvedValue({ data: {} } as never);
    const user = userEvent.setup();
    renderWithProviders(<GuestDetailDrawer vm={vm} controllerId="controller" isOpen onClose={() => {}} onAction={vi.fn()} />);
    await user.click(screen.getByRole('tab', { name: /cloud-init/i }));
    // Each tab names a panel that is there, also the ones that are not open.
    for (const tab of screen.getAllByRole('tab')) expect(document.getElementById(tab.getAttribute('aria-controls')!)).not.toBeNull();
    const nameserver = await screen.findByLabelText('Nameserver');
    await waitFor(() => expect(nameserver).toHaveValue('192.0.2.53'));
    await user.clear(nameserver);
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(hypervisorApi.updateCloudInit).toHaveBeenCalledTimes(1));
    expect(vi.mocked(hypervisorApi.updateCloudInit).mock.calls[0][3]).toEqual({
      ciuser: 'ubuntu', cipassword: undefined, sshkeys: undefined, ipconfig0: undefined, nameserver: '', searchdomain: 'example.test',
    });
  });

  it('never clears a field the read did not show', () => {
    expect(clearableCloudInit('', undefined)).toBeUndefined();
    expect(clearableCloudInit('  ', '')).toBeUndefined();
    expect(clearableCloudInit('', 'example.test')).toBe('');
    expect(clearableCloudInit(' new.example.test ', 'example.test')).toBe('new.example.test');
  });
});
