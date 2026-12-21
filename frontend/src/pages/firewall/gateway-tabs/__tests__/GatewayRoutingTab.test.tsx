// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The routing tab reads OPNsense's "0" / "1" route flag, shows the ARP interface by name, and leaves out the
 * Manufacturer column where no row has one (pfSense never sends it). The ARP card stands alone on the MikroTik IP tab,
 * where RouterOS sends no hostname.
 */
import { describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';

import { GatewayArpCard, GatewayRoutingTab } from '../GatewayRoutingTab';
import { renderWithProviders } from '@/test-utils';

function renderTab(over: Record<string, unknown>) {
  return renderWithProviders(
    <GatewayRoutingTab staticRoutes={[]} routesLoading={false} routingTable={[]} rtLoading={false} arpEntries={[]} arpLoading={false}
      onAddRoute={vi.fn()} onDeleteRoute={vi.fn()} {...over} />,
  );
}

describe('GatewayRoutingTab', () => {
  it('reads an OPNsense "0" disabled flag as an active route', () => {
    renderTab({ staticRoutes: [
      { uuid: 'r1', network: '10.20.0.0/16', gateway: 'WG_DC', disabled: '0' },
      { uuid: 'r2', network: '10.99.0.0/24', gateway: 'VENDOR', disabled: '1' },
    ] });
    const on = screen.getByText('10.20.0.0/16').closest('tr') as HTMLElement;
    const off = screen.getByText('10.99.0.0/24').closest('tr') as HTMLElement;
    expect(on.querySelector('.text-success')).not.toBeNull();
    expect(off.querySelector('.text-success')).toBeNull();
  });

  it('names the ARP interface and shows Manufacturer only where a row has one', () => {
    const { unmount } = renderTab({ arpEntries: [
      { ip_address: '10.10.0.2', mac_address: '02:00:00:00:10:01', interface: 'igc2', interface_name: 'LAN', manufacturer: 'Example Networks' },
    ] });
    const row = screen.getByText('10.10.0.2').closest('tr') as HTMLElement;
    expect(within(row).getByText('LAN')).toBeInTheDocument();
    expect(screen.getByText('Manufacturer')).toBeInTheDocument();
    unmount();
    renderTab({ arpEntries: [{ ip_address: '10.30.0.10', mac_address: '02:00:00:31:00:06', interface: 'igc1' }] });
    expect(screen.getByText('igc1')).toBeInTheDocument();
    expect(screen.queryByText('Manufacturer')).not.toBeInTheDocument();
  });

  it('leaves out Hostname where no row has one (RouterOS) and marks a static entry', () => {
    renderWithProviders(<GatewayArpCard arpLoading={false} arpEntries={[
      { address: '10.20.0.10', ip_address: '10.20.0.10', mac_address: '02:00:00:00:70:10', interface: 'ether1', dynamic: 'false', hostname: null, permanent: true },
      { address: '10.20.10.21', ip_address: '10.20.10.21', mac_address: '02:00:00:00:70:21', interface: 'vlan10-servers', dynamic: 'true', hostname: null, permanent: false },
    ]} />);
    expect(screen.queryByText('Hostname')).not.toBeInTheDocument();
    const fixed = screen.getByText('10.20.0.10').closest('tr') as HTMLElement;
    expect(within(fixed).getByText('Permanent')).toBeInTheDocument();
    expect(within(screen.getByText('10.20.10.21').closest('tr') as HTMLElement).getByText('Dynamic')).toBeInTheDocument();
  });
});
