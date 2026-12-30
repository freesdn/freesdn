// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until 2026-12-08 the cloud-init Save was enabled with nothing changed, and staged a Proxmox write that changed
 * nothing; the PBX trunk edit's "Save changes" likewise rewrote the trunk as it was. Both wait for a change now.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { GuestDetailDrawer } from '../GuestDetailDrawer';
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

it('cloud-init Save waits for a change', async () => {
  vi.mocked(hypervisorApi.getCloudInit).mockResolvedValue({ data: { ciuser: 'ubuntu', nameserver: '192.0.2.53', searchdomain: 'example.test' } } as never);
  vi.mocked(hypervisorApi.updateCloudInit).mockResolvedValue({ data: {} } as never);
  const user = userEvent.setup();
  renderWithProviders(<GuestDetailDrawer vm={vm} controllerId="controller" isOpen onClose={() => {}} onAction={vi.fn()} />);
  await user.click(screen.getByRole('tab', { name: /cloud-init/i }));
  const nameserver = await screen.findByLabelText('Nameserver');
  await waitFor(() => expect(nameserver).toHaveValue('192.0.2.53'));
  const save = screen.getByRole('button', { name: 'Save' });
  expect(save).toBeDisabled();
  await user.type(screen.getByLabelText('Search domain'), 'x');
  expect(save).toBeEnabled();
  await user.type(screen.getByLabelText('Search domain'), '{Backspace}');
  expect(save).toBeDisabled();
});

it('empties the password after a save, so that the next one does not send it again', async () => {
  vi.mocked(hypervisorApi.getCloudInit).mockResolvedValue({ data: { ciuser: 'ubuntu' } } as never);
  vi.mocked(hypervisorApi.updateCloudInit).mockReset().mockResolvedValue({ data: {} } as never);
  const user = userEvent.setup();
  renderWithProviders(<GuestDetailDrawer vm={vm} controllerId="controller" isOpen onClose={() => {}} onAction={vi.fn()} />);
  await user.click(screen.getByRole('tab', { name: /cloud-init/i }));
  await waitFor(() => expect(screen.getByLabelText('User')).toHaveValue('ubuntu'));
  await user.type(screen.getByLabelText('Password'), 'made-up-value');
  await user.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(screen.getByLabelText('Password')).toHaveValue(''));
  expect(vi.mocked(hypervisorApi.updateCloudInit).mock.calls[0][3]).toMatchObject({ cipassword: 'made-up-value' });
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
});

it('the PBX trunk edit waits for a change', () => {
  const src = readFileSync(join(__dirname, '..', '..', '..', 'voip', 'PBXDetailPage.tsx'), 'utf8');
  expect(src).toContain('disabled={updateTrunkMutation.isPending || trunkUnchanged ||');
  expect(src).toMatch(/setTrunkEditForm\(form\);\s+setTrunkSavedForm\(form\);/);
});
