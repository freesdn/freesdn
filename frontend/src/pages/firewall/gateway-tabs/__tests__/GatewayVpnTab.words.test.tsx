// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The VPN tab printed vendor words as they came: a WireGuard handshake's status "online"/"offline" (the adapters'
 * OPNsense words), an IPsec phase 1's family "inet"/"inet6"/"inet46" and its IKE version "ikev2". They read as
 * translated badges, IPv4/IPv6 and IKEv2 now; anything else is shown as sent.
 */
import { render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { GatewayVpnTab, type GatewayVpnTabProps } from '../GatewayVpnTab';

vi.mock('react-i18next', () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));
vi.mock('../useGatewayNotSupported', () => ({
  useGatewayReadNotice: () => () => undefined,
  useGatewayTableEmpty: () => () => <p>none</p>,
}));

const noop = vi.fn();
const props = {
  wgServers: [], wgPeers: [], wgLoading: false, wgHandshakesData: undefined, onAddWgServer: noop, onAddWgPeer: noop,
  onDeleteWgServer: noop, onDeleteWgPeer: noop,
  ovpnInstances: [], ovpnSessions: [], ovpnLoading: false, onAddOvpn: noop, onDeleteOvpnInstance: noop, onKillOvpnSession: noop,
  ipsecPhase1: [], ipsecPhase2: [], ipsecLoading: false, ipsecStatusData: undefined, onApplyIpsec: noop,
  onConnectIpsec: noop, onDisconnectIpsec: noop,
  tailscaleData: undefined, tailscaleLoading: false, vpn: undefined, vpnLoading: false,
} as GatewayVpnTabProps;
const row = (text: string) => within(screen.getByText(text).closest('tr')!);

describe('VPN tab vendor words', () => {
  it("shows a handshake's status as a translated badge", () => {
    render(
      <GatewayVpnTab
        {...props}
        wgHandshakesData={{ data: { handshakes: [
          { peer: 'branch-02', endpoint: '198.51.100.20:51820', latest_handshake: 1, status: 'online' },
          { peer: 'laptop', endpoint: '', latest_handshake: 0, status: 'offline' },
          { peer: 'odd', endpoint: '', latest_handshake: 0, status: 'unknown-state' },
        ] } }}
      />,
    );
    expect(row('branch-02').getByText('GatewayVpnTab.status.online')).toBeInTheDocument();
    expect(row('laptop').getByText('GatewayVpnTab.status.offline')).toBeInTheDocument();
    expect(row('odd').getByText('unknown-state')).toBeInTheDocument();
  });

  it("names an IPsec phase 1's family and IKE version in plain words", () => {
    render(
      <GatewayVpnTab
        {...props}
        ipsecPhase1={[
          { uuid: 'a', description: 'HQ to Branch', remote_gateway: '198.51.100.20', ike_version: 'ikev2', protocol: 'inet' },
          { uuid: 'b', description: 'Dual stack', remote_gateway: '2001:db8::1', iketype: 'ike', protocol: 'inet46' },
        ]}
      />,
    );
    expect(row('HQ to Branch').getByText('IKEv2')).toBeInTheDocument();
    expect(row('HQ to Branch').getByText('IPv4')).toBeInTheDocument();
    expect(row('Dual stack').getByText('ike')).toBeInTheDocument();
    expect(row('Dual stack').getByText('IPv4 + IPv6')).toBeInTheDocument();
  });

  it("names an OpenVPN instance's role and pfSense mode instead of the raw words", () => {
    render(
      <GatewayVpnTab
        {...props}
        ovpnInstances={[
          { id: 'ovpns1', description: 'Branch remote access', role: 'server', enabled: true, mode: 'server_tls_user', tunnel_network: '10.252.0.0/24' },
          { id: 'ovpnc1', description: 'Uplink', role: 'client', enabled: false },
        ]}
      />,
    );
    expect(screen.getByText(/GatewayVpnTab\.openvpn\.modes\.server_tls_user/)).toBeInTheDocument();
    expect(screen.getByText(/GatewayVpnTab\.openvpn\.roles\.client/)).toBeInTheDocument();
    expect(screen.queryByText(/^server ·/)).not.toBeInTheDocument();
  });
});
