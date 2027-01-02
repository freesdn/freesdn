// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The switch port table is the shared DataTable: compact rows, numbers
 * aligned right, every port reachable (the old virtualised table drew only
 * the first rows of a 48-port switch and had no spacer to scroll the rest
 * into view), selection boxes named after the port, the server's reason with
 * a retry when the ports fail to load, and the reason a disabled control is
 * disabled.
 */
import { describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError, AxiosHeaders, type AxiosResponse } from 'axios';

import { PortsTab, type PortsTabPort, type PortsTabProps } from '../PortsTab';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';

const port = (index: number, over: Partial<PortsTabPort> = {}): PortsTabPort => ({
  id: `p${index}`,
  port_index: index,
  port_name: `Port ${index}`,
  port_type: 'rj45',
  enabled: true,
  link_status: 'up',
  link_speed: 1000,
  vlan_mode: 'access',
  native_vlan: 10,
  tagged_vlans: [],
  poe_enabled: false,
  tx_bytes: 0,
  rx_bytes: 0,
  tx_packets: 0,
  rx_packets: 0,
  tx_errors: 0,
  rx_errors: 0,
  tx_utilization: 0,
  rx_utilization: 0,
  ...over,
});

const mutation = { isPending: false, mutate: vi.fn() };

function renderTab(props: Partial<PortsTabProps> = {}) {
  return renderWithProviders(
    <PortsTab
      ports={[port(1), port(2, { native_vlan: 4094 })]}
      selectedSwitchId="sw-1"
      showPortControls
      showPoeControls
      portDisabledReason={undefined}
      portBounceMutation={mutation}
      poeCycleMutation={mutation}
      portToggleMutation={mutation}
      poeToggleMutation={mutation}
      onPortEdit={vi.fn()}
      onApplyProfile={vi.fn()}
      {...props}
    />,
  );
}

describe('PortsTab table', () => {
  it('renders compact rows with VLAN and speed aligned right', () => {
    renderTab();
    const table = screen.getByRole('table');
    expect(within(table).getByRole('columnheader', { name: /VLAN/ }).className).toMatch(/text-right/);
    const cell = within(table).getByText('4094').closest('td') as HTMLElement;
    expect(cell.className).toMatch(/text-right/);
    expect(cell.className).toMatch(/py-2/);
  });

  it('keeps sent and received traffic in one column, and long names on one line', () => {
    renderTab({ ports: [port(1, { port_name: 'Reception Phone 101 (desk)', tx_bytes: 2048, rx_bytes: 4096 })] });
    const table = screen.getByRole('table');
    expect(within(table).getByRole('columnheader', { name: /Traffic/ })).toBeInTheDocument();
    expect(within(table).queryByRole('columnheader', { name: /TX sum/ })).toBeNull();
    const cell = within(table).getByText(/↑/).closest('td') as HTMLElement;
    expect(cell).toHaveTextContent(/↓/);
    const name = within(table).getByText('Reception Phone 101 (desk)');
    expect(name.className).toMatch(/\btruncate\b/);
    expect(name).toHaveAttribute('title', 'Reception Phone 101 (desk)');
  });

  it('shows every port of a 48-port switch', () => {
    renderTab({ ports: Array.from({ length: 48 }, (_, i) => port(i + 1)) });
    const table = screen.getByRole('table');
    expect(within(table).getByText('Port 48')).toBeInTheDocument();
    expect(within(table).getAllByRole('row')).toHaveLength(49);
  });

  it('names each selection box after its port and offers the profile for the selection', async () => {
    const onApplyProfile = vi.fn();
    renderTab({ onApplyProfile });
    await userEvent.setup().click(screen.getByRole('checkbox', { name: 'Select Port 2' }));
    fireEvent.click(screen.getByRole('button', { name: /Apply profile \(1\)/ }));
    expect(onApplyProfile).toHaveBeenCalledWith(['p2']);
  });

  it("shows the server's reason and a retry when the ports fail to load", async () => {
    const response = {
      status: 502,
      statusText: 'Bad Gateway',
      headers: {},
      config: { headers: new AxiosHeaders() },
      data: { error: { code: 502, message: 'Switch did not answer', request_id: 'r1' } },
    } as AxiosResponse;
    const error = new AxiosError('Request failed with status code 502', 'ERR_BAD_RESPONSE', response.config, null, response);
    const onRetry = vi.fn();
    renderTab({ ports: [], error, onRetry });
    expect(await screen.findByText('Switch did not answer')).toBeInTheDocument();
    expect(screen.queryByText('Request failed with status code 502')).toBeNull();
    await userEvent.setup().click(screen.getByRole('button', { name: /try again|retry/i }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it('calls a port that is switched off disabled, whatever its link says', () => {
    renderTab({ ports: [port(1, { enabled: false, link_status: 'down' })] });
    const row = within(screen.getByRole('table')).getAllByRole('row')[1];
    expect(within(row).getByText('Disabled')).toBeInTheDocument();
    expect(within(row).queryByText('Down')).toBeNull();
  });

  it('offers no PoE actions on an SFP port and does not call its PoE off', async () => {
    const user = userEvent.setup();
    renderTab({ ports: [port(1, { port_type: 'sfp', poe_enabled: null }), port(2, { poe_enabled: null })] });
    expect(within(screen.getByRole('table')).queryByText('Off')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Actions for Port 1' }));
    await screen.findByRole('menuitem', { name: 'Configure' });
    expect(screen.queryByRole('menuitem', { name: /PoE/ })).toBeNull();
    await user.keyboard('{Escape}');
    // A copper port may have PoE that was not reported: the action stays.
    await user.click(await screen.findByRole('button', { name: 'Actions for Port 2' }));
    expect(await screen.findByRole('menuitem', { name: 'Enable PoE' })).toBeInTheDocument();
  });

  it('names the kind of slot the switch reported, and has no PoE for any of them', async () => {
    const user = userEvent.setup();
    renderTab({ ports: [
      port(1), port(2, { port_type: 'sfp', poe_enabled: null }), port(3, { port_type: 'sfp+', poe_enabled: null }), port(4, { port_type: 'qsfp', poe_enabled: null }),
    ] });
    const rows = within(screen.getByRole('table')).getAllByRole('row').slice(1);
    expect(rows.map((r) => within(r).queryByText(/SFP/)?.textContent ?? '')).toEqual(['', 'SFP', 'SFP+', 'QSFP']);
    await user.click(screen.getByRole('button', { name: 'Actions for Port 3' }));
    await screen.findByRole('menuitem', { name: 'Configure' });
    expect(screen.queryByRole('menuitem', { name: /PoE/ })).toBeNull();
  });

  it('does not bounce a port that is switched off, and says why', async () => {
    const user = userEvent.setup();
    const bounce = { isPending: false, mutate: vi.fn() };
    renderTab({ ports: [port(1, { enabled: false, link_status: 'down' }), port(2)], portBounceMutation: bounce });
    await user.click(screen.getByRole('button', { name: 'Actions for Port 1' }));
    const off = await screen.findByRole('menuitem', { name: /^Bounce port/ });
    expect(off).toHaveAttribute('aria-disabled', 'true');
    expect(off).toHaveTextContent('The port is switched off');
    fireEvent.click(off);
    expect(bounce.mutate).not.toHaveBeenCalled();
    await user.keyboard('{Escape}');
    await user.click(await screen.findByRole('button', { name: 'Actions for Port 2' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Bounce port' }));
    const ask = await screen.findByRole('alertdialog', { name: 'Bounce “Port 2”?' });
    expect(ask).toHaveTextContent(/the port that leads to the controller: .* it stays off\./);
    // Enter on the button that has the focus dismisses the question.
    await waitFor(() => expect(within(ask).getByRole('button', { name: 'Cancel' })).toHaveFocus());
    await user.keyboard('{Enter}');
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(bounce.mutate).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Actions for Port 2' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Bounce port' }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Bounce port' }));
    await waitFor(() => expect(bounce.mutate).toHaveBeenCalledWith({ switchId: 'sw-1', portIndex: 2 }));
  });

  it('gives the disabled control its reason', async () => {
    renderTab({ showPortControls: false, portDisabledReason: 'This switch is read-only' });
    const buttons = screen.getAllByRole('button', { name: 'This switch is read-only' });
    expect(buttons[0]).toBeDisabled();
    const wrapper = buttons[0].parentElement as HTMLElement;
    expect(wrapper).toHaveAttribute('tabindex', '0');
    fireEvent.focus(wrapper);
    expect((await screen.findAllByText('This switch is read-only')).length).toBeGreaterThan(0);
  });
});

/** The picture of the ports: the row menu greyed "Configure" for these accounts and switches, the picture did not. */
describe('the port grid', () => {
  const gridPort = (n: number) => screen.getAllByRole('button', { name: String(n) })[0];

  it('opens a port and selects several for somebody who may change them', async () => {
    const onPortEdit = vi.fn();
    renderTab({ onPortEdit });
    expect(screen.getByText(/^Click on a port to configure/)).toBeInTheDocument();
    fireEvent.click(gridPort(1));
    expect(onPortEdit).toHaveBeenCalledTimes(1);
    fireEvent.click(gridPort(1), { shiftKey: true });
    fireEvent.click(gridPort(2), { shiftKey: true });
    expect(screen.getByRole('button', { name: 'Apply profile (2)' })).toBeEnabled();
  });

  it('opens and selects nothing for an account that may only look', () => {
    const before = useAuthStore.getState().user;
    useAuthStore.setState({ user: makeUser({ role: 'viewer', is_org_admin: false, permissions: ['network:read'] }) });
    try {
      const onPortEdit = vi.fn();
      renderTab({ onPortEdit });
      fireEvent.click(gridPort(1));
      fireEvent.click(gridPort(2), { shiftKey: true });
      expect(onPortEdit).not.toHaveBeenCalled();
      expect(screen.queryByRole('button', { name: /Apply profile/ })).not.toBeInTheDocument();
      expect(screen.queryByText(/^Click on a port to configure/)).not.toBeInTheDocument();
    } finally {
      act(() => useAuthStore.setState({ user: before }));
    }
  });

  it('opens nothing on a switch whose ports FreeSDN cannot set', () => {
    const onPortEdit = vi.fn();
    renderTab({ onPortEdit, showPortControls: false });
    fireEvent.click(gridPort(1));
    expect(onPortEdit).not.toHaveBeenCalled();
  });

  it('names the VLAN mode in words, not with the code the server sends', async () => {
    renderTab({ ports: [port(1, { vlan_mode: 'trunk' }), port(2)] });
    fireEvent.focus(gridPort(1));
    expect((await screen.findAllByText('VLAN: 10 (Trunk)')).length).toBeGreaterThan(0);
  });
});
