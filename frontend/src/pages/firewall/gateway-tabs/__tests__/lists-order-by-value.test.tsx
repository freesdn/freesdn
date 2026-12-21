// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Two lists ordered by their text instead of their value until 2026-12-08: the DHCP lease Expires column sorted the
 * formatted date ("Feb 1, 2027" came before "Mar 1, 2026"), and a Proxmox guest's configuration listed
 * net10 before net2 and scsi10 before scsi9.
 */
import { expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosHeaders } from 'axios';
import { GatewayDhcpTab, type GatewayDhcpTabProps } from '../GatewayDhcpTab';
import { EditConfigDialog } from '@/pages/hypervisor/components/dialogs/EditConfigDialog';
import { hypervisorApi, type HypervisorVM } from '@/lib/api';
import { deviceTimeOrder } from '@/lib/zonedTime';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';

vi.mock('../useGatewayNotSupported', () => ({
  useGatewayNotSupported: () => () => undefined,
  useGatewayReadNotice: () => () => undefined,
  useGatewayTableEmpty: () => () => <p>none</p>,
}));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, hypervisorApi: { getVMConfig: vi.fn(), updateConfig: vi.fn(), getGuestAgentInfo: vi.fn() } };
});

it('the lease Expires column sorts by time, not by the shown text', async () => {
  const lease = (ip: string, ends: string) => ({ ip_address: ip, mac_address: '02:00:00:00:00:01', hostname: ip, ends });
  const props = {
    dhcpLeases: [
      lease('192.0.2.10', '2027-02-01T08:00:00Z'),
      lease('192.0.2.11', '2026-03-01T08:00:00Z'),
      lease('192.0.2.12', '2026-12-31T08:00:00Z'),
    ],
    dhcpLoading: false, dhcpStatic: [], dhcpStaticLoading: false, keaSubnetsLoading: false, keaLeasesLoading: false,
    dhcpRelayLoading: false, onAddStatic: vi.fn(), onEditStatic: vi.fn(), onDeleteStatic: vi.fn(),
  } as unknown as GatewayDhcpTabProps;
  const user = userEvent.setup();
  render(<GatewayDhcpTab {...props} />);
  await user.click(screen.getByRole('button', { name: 'Expires' }));
  const ips = screen.getAllByRole('row').map((r) => r.querySelector('td')?.textContent).filter((t) => t?.startsWith('192.0.2.'));
  expect(ips).toEqual(['192.0.2.11', '192.0.2.12', '192.0.2.10']);
  expect(deviceTimeOrder(1765267200)).toBe(1765267200000);
  expect(deviceTimeOrder('')).toBeUndefined();
});

it('a guest lists its network devices and disks in number order', async () => {
  const ok = <T,>(data: T) => ({ data, status: 200, statusText: 'OK', headers: {}, config: { headers: new AxiosHeaders() } });
  vi.mocked(hypervisorApi.getVMConfig).mockResolvedValue(ok({
    digest: 'a'.repeat(40), cores: 2, memory: 512,
    net10: 'virtio=02:00:00:00:00:0a,bridge=vmbr0', net2: 'virtio=02:00:00:00:00:02,bridge=vmbr0', net1: 'virtio=02:00:00:00:00:01,bridge=vmbr0',
    scsi10: 'local:vm-101-disk-10,size=8G', scsi9: 'local:vm-101-disk-9,size=8G',
  }) as never);
  const vm = { id: null, vmid: 101, name: 'guest', node: 'pve1', vm_type: 'qemu', status: 'stopped', tags: [] } as unknown as HypervisorVM;
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  renderWithProviders(<EditConfigDialog open onClose={() => {}} controllerId="c1" vm={vm} />, { queryClient });
  await user.click(await screen.findByRole('tab', { name: /Network/ }));
  expect(screen.getAllByText(/^net\d+$/).map((c) => c.textContent)).toEqual(['net1', 'net2', 'net10']);
  await user.click(screen.getByRole('tab', { name: /Disks/ }));
  expect(screen.getAllByText(/^scsi\d+$/).map((c) => c.textContent)).toEqual(['scsi9', 'scsi10']);
});
