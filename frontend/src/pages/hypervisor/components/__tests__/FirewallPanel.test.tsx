// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { FirewallPanel } from '../FirewallPanel';
import { hypervisorApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import { useUIStore } from '@/stores';
import type { FirewallReviewIntent } from '@/lib/api/hypervisor';

vi.mock('@/lib/api', () => ({ hypervisorApi: { getClusterFirewallRules: vi.fn(), getNodeFirewallRules: vi.fn(), getGuestFirewallRules: vi.fn() } }));
vi.mock('@/components/gateways/PendingChangesDrawer', () => ({ PendingChangesDrawer: ({ gatewayName }: { gatewayName: string }) => <output aria-label="drawer for">{gatewayName}</output> }));
vi.mock('../dialogs/FirewallOperationDialog', () => ({ FirewallOperationDialog: ({ intent }: { intent: FirewallReviewIntent }) => <output aria-label="selected intent">{JSON.stringify(intent)}</output> }));
beforeEach(() => {
  vi.resetAllMocks(); useUIStore.setState({ readOnlyMode: false });
  const response = { data: [{ pos: 0, action: 'ACCEPT', type: 'in', enable: true, comment: 'scope-rule' }] };
  for (const method of [hypervisorApi.getClusterFirewallRules, hypervisorApi.getNodeFirewallRules, hypervisorApi.getGuestFirewallRules]) {
    vi.mocked(method).mockResolvedValue(response as Awaited<ReturnType<typeof method>>);
  }
});
describe('firewall scope selection', () => {
  it('deletes a displayed cluster rule at cluster scope, even when nodes exist', async () => {
    renderWithProviders(<FirewallPanel controllerId="controller" nodes={[{ node: 'pve1' }]} />);
    await screen.findByText('scope-rule');
    await userEvent.click(screen.getByRole('button', { name: 'Review delete: rule 0' }));
    expect(JSON.parse(screen.getByLabelText('selected intent').textContent!)).toMatchObject({ target: { scope: 'cluster' }, action: 'delete', pos: 0 });
    expect(hypervisorApi.getNodeFirewallRules).not.toHaveBeenCalled();
  });
  it('changes both the rule query and operation target when a node is selected', async () => {
    renderWithProviders(<FirewallPanel controllerId="controller" nodes={[{ node: 'pve1' }]} />);
    await userEvent.selectOptions(screen.getByLabelText('Firewall scope'), 'pve1');
    await waitFor(() => expect(hypervisorApi.getNodeFirewallRules).toHaveBeenCalledWith('controller', 'pve1'));
    await screen.findByText('scope-rule');
    await userEvent.click(screen.getByRole('button', { name: 'Review delete: rule 0' }));
    expect(JSON.parse(screen.getByLabelText('selected intent').textContent!)).toMatchObject({ target: { scope: 'node', node: 'pve1' }, action: 'delete', pos: 0 });
  });
  it('keeps container identity in guest queries and intents', async () => {
    renderWithProviders(<FirewallPanel controllerId="controller" guest={{ node: 'pve2', vm_type: 'lxc', vmid: 120 }} />);
    await screen.findByText('scope-rule');
    await userEvent.click(screen.getByRole('button', { name: 'Review delete: rule 0' }));
    expect(hypervisorApi.getGuestFirewallRules).toHaveBeenCalledWith('controller', 'pve2', 'lxc', 120);
    expect(JSON.parse(screen.getByLabelText('selected intent').textContent!)).toMatchObject({ target: { scope: 'guest', node: 'pve2', vm_type: 'lxc', vmid: 120 } });
  });
  // The guest drawer is 576 px wide at most: three worded buttons in the pinned column left 60 px for the rule itself.
  it('in the guest drawer the row buttons are icons that keep their names', async () => {
    renderWithProviders(<FirewallPanel controllerId="controller" guest={{ node: 'pve2', vm_type: 'qemu', vmid: 120 }} />);
    await screen.findByText('scope-rule');
    for (const name of ['Review toggle', 'Review delete']) {
      const button = screen.getByRole('button', { name: `${name}: rule 0` });
      expect(button).toHaveTextContent('');
      expect(button).toHaveAttribute('title', name);
    }
  });
  // Worded, the three buttons took 433 px of the pinned column: at 1440 px the destination port of every rule was behind them.
  it('words the row buttons only on a screen with room for the whole rule beside them', async () => {
    renderWithProviders(<FirewallPanel controllerId="controller" nodes={[{ node: 'pve1' }]} />);
    await screen.findByText('scope-rule');
    for (const name of ['Review toggle', 'Review delete']) {
      const button = screen.getByRole('button', { name: `${name}: rule 0` });
      expect(button).toHaveAttribute('title', name);
      expect(within(button).getByText(name)).toHaveClass('hidden', 'min-[144rem]:inline');
    }
  });
  it('refuses an unknown guest type instead of selecting QEMU implicitly', async () => {
    renderWithProviders(<FirewallPanel controllerId="controller" guest={{ node: 'pve1', vm_type: 'unknown', vmid: 101 }} />);
    expect(screen.getByRole('alert')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Review new rule' })).toBeDisabled();
    expect(hypervisorApi.getGuestFirewallRules).not.toHaveBeenCalled();
  });

  // The API sends the macro, protocol, source port, interface and log level; the table left them out, so a rule for
  // SSH on one bridge read as "everything is allowed in".
  it('shows what limits a rule: macro, protocol, source port, interface and log', async () => {
    vi.mocked(hypervisorApi.getClusterFirewallRules).mockResolvedValue({ data: [
      { pos: 0, action: 'ACCEPT', type: 'in', enable: true, macro: 'SSH', proto: null, sport: null, iface: 'vmbr1', log: 'warning' },
      { pos: 1, action: 'DROP', type: 'in', enable: true, macro: null, proto: 'udp', sport: '5353', iface: null, log: null },
    ] } as never);
    renderWithProviders(<FirewallPanel controllerId="controller" />);
    const ssh = (await screen.findByText('SSH')).closest('tr')!;
    const cell = (row: HTMLElement, header: string) =>
      within(row).getAllByRole('cell')[screen.getAllByRole('columnheader').findIndex((h) => h.textContent === header)];
    expect(cell(ssh, 'Service (macro)')).toHaveTextContent('SSH');
    expect(cell(ssh, 'Interface')).toHaveTextContent('vmbr1');
    expect(cell(ssh, 'Log')).toHaveTextContent('warning');
    const mdns = screen.getByText('5353').closest('tr')!;
    expect(cell(mdns, 'Protocol')).toHaveTextContent('udp');
    expect(cell(mdns, 'Source port')).toHaveTextContent('5353');
    expect(cell(mdns, 'Service (macro)')).toHaveTextContent('-');
  });

  it('opens Pending changes under the cluster name, not its internal ID', async () => {
    renderWithProviders(<FirewallPanel controllerId="8a1b-uuid" controllerName="Main cluster" />);
    await userEvent.click(screen.getByRole('button', { name: 'Pending changes' }));
    expect(screen.getByLabelText('drawer for')).toHaveTextContent('Main cluster');
    expect(screen.getByLabelText('drawer for')).not.toHaveTextContent('8a1b-uuid');
  });
});
