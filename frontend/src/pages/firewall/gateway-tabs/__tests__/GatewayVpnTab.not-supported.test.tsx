import { render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { GatewayVpnTab, type GatewayVpnTabProps } from '../GatewayVpnTab';

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, opts?: Record<string, unknown>) =>
      opts && 'count' in opts ? `${key}:${String(opts.count)}` : opts && 'instances' in opts ? `${String(opts.instances)}|${String(opts.sessions)}` : key,
  }),
}));
const unsupported = vi.hoisted(() => ({ reads: new Set<string>() }));
vi.mock('../useGatewayNotSupported', () => {
  const readNotice = (...reads: string[]) =>
    reads.every((r) => unsupported.reads.has(r)) ? <p>not-supported:{reads.join(',')}</p> : undefined;
  return {
    useGatewayReadNotice: () => readNotice,
    useGatewayTableEmpty: () => (...reads: string[]) => readNotice(...reads) ?? <p>returned-none:{reads.join(',')}</p>,
  };
});

const noop = vi.fn();
const props = {
  wgServers: [], wgPeers: [], wgLoading: false, wgHandshakesData: undefined, onAddWgServer: noop, onAddWgPeer: noop,
  onDeleteWgServer: noop, onDeleteWgPeer: noop,
  ovpnInstances: [], ovpnSessions: [], ovpnLoading: false, onAddOvpn: noop, onDeleteOvpnInstance: noop, onKillOvpnSession: noop,
  ipsecPhase1: [], ipsecPhase2: [], ipsecLoading: false, ipsecStatusData: undefined, onApplyIpsec: noop,
  onConnectIpsec: noop, onDisconnectIpsec: noop,
  tailscaleData: undefined, tailscaleLoading: false, vpn: undefined, vpnLoading: false,
} as GatewayVpnTabProps;

describe('gateway VPN cards with no rows', () => {
  it('say the read is not supported where it answered 501, not that nothing is configured', () => {
    unsupported.reads = new Set(['wireguard', 'openvpn', 'ipsec']);
    render(<GatewayVpnTab {...props} />);
    for (const read of ['wireguard', 'openvpn', 'ipsec']) expect(screen.getByText(`not-supported:${read}`)).toBeInTheDocument();
    expect(screen.queryByText('GatewayVpnTab.wireguard.empty')).not.toBeInTheDocument();
    expect(screen.queryByText('GatewayVpnTab.openvpn.empty')).not.toBeInTheDocument();
    expect(screen.queryByText('GatewayVpnTab.ipsec.empty')).not.toBeInTheDocument();
  });

  it('say nothing is configured where the read answered an empty list', () => {
    unsupported.reads = new Set();
    render(<GatewayVpnTab {...props} />);
    expect(screen.getByText('GatewayVpnTab.wireguard.empty')).toBeInTheDocument();
    expect(screen.getByText('GatewayVpnTab.openvpn.empty')).toBeInTheDocument();
    expect(screen.getByText('GatewayVpnTab.ipsec.empty')).toBeInTheDocument();
  });

  it('shows a peer endpoint and allowed IPs as the adapters name them', () => {
    // pfSense (27.01) and OPNsense peer rows: neither has allowed_ips or endpoint.
    unsupported.reads = new Set();
    render(
      <GatewayVpnTab
        {...props}
        wgPeers={[
          { name: 'pf laptop', public_key: 'peer-public-key-pfsense=', endpoint_address: '198.51.100.40', endpoint_port: 51820, tunnel_address: '10.66.0.2/32' },
          { uuid: 'p-2', name: 'opn phone', public_key: '', server_address: '203.0.113.9', server_port: 51821, tunnel_address: '10.66.0.3/32, fd00::3/128' },
          { uuid: 'p-3', name: 'dynamic', tunnel_address: '10.66.0.4/32' },
        ]}
      />,
    );
    expect(screen.getByText('198.51.100.40:51820')).toBeInTheDocument();
    expect(screen.getByText('203.0.113.9:51821')).toBeInTheDocument();
    expect(screen.getByText('10.66.0.2/32')).toBeInTheDocument();
    expect(screen.getByText('10.66.0.3/32, fd00::3/128')).toBeInTheDocument();
    // The whole key, cut by CSS only, with a copy button (a peer needs all of it).
    expect(screen.getByText('peer-public-key-pfsense=')).toHaveAttribute('title', 'peer-public-key-pfsense=');
    expect(screen.getAllByRole('button', { name: /^GatewayVpnTab.copyPublicKey/ })).toHaveLength(1);
    expect(screen.queryByText(/undefined/)).not.toBeInTheDocument();
  });

  it('shows the whole public key of a WireGuard server, to give to its peers', () => {
    unsupported.reads = new Set();
    render(<GatewayVpnTab {...props} wgServers={[{ uuid: 's-1', name: 'wg-hq', listen_port: 51820, public_key: 'server-public-key-example=' }]} />);
    expect(screen.getByText('server-public-key-example=')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^GatewayVpnTab.copyPublicKey/ })).toBeInTheDocument();
  });

  it('shows a phase 2 proposal as pfSense (proposal) and OPNsense (esp_proposals) send it', () => {
    unsupported.reads = new Set();
    render(
      <GatewayVpnTab
        {...props}
        ipsecPhase1={[{ description: 'Branch to HQ', remote_gateway: '203.0.113.10', connected: true }]}
        ipsecPhase2={[
          { description: 'pf child', mode: 'tunnel', proposal: 'aes256gcm16-modp2048', local: '10.30.0.0/16', remote: '10.10.0.0/16' },
          { uuid: 'c-2', kind: 'child', description: 'opn child', esp_proposals: 'aes256-sha256-modp2048', remote: '10.40.0.0/16' },
        ]}
      />,
    );
    expect(screen.getByText('GatewayVpnTab.columns.proposal')).toBeInTheDocument();
    expect(screen.getByText('aes256gcm16-modp2048')).toBeInTheDocument();
    expect(screen.getByText('aes256-sha256-modp2048')).toBeInTheDocument();
  });

  it('offers connect on a tunnel, not on its phase 2', () => {
    // As the OPNsense adapter lists a tunnel set up under IPsec Connections.
    unsupported.reads = new Set();
    render(
      <GatewayVpnTab
        {...props}
        ipsecPhase1={[{ uuid: 'conn-1', kind: 'connection', description: 'to lab pfSense', remote_gateway: '10.250.0.12', ike_version: 'IKEv2', connected: false }]}
        ipsecPhase2={[{ uuid: 'child-1', kind: 'child', description: 'LANs', remote: '10.251.2.0/24', connected: false }]}
      />,
    );
    expect(screen.getByText('10.250.0.12')).toBeInTheDocument();
    expect(screen.getByText('10.251.2.0/24')).toBeInTheDocument();
    expect(screen.getAllByText('GatewayVpnTab.actions.connect')).toHaveLength(1);
  });

  it('calls a tunnel disconnected only when the gateway said so', () => {
    // OPNsense's own tunnel table (ipsec/tunnel/searchPhase1), which FreeSDN passes on, does not say whether one is up:
    // every one of them read "Disconnected", a working tunnel too.
    unsupported.reads = new Set();
    render(
      <GatewayVpnTab
        {...props}
        ipsecPhase1={[
          { id: 1, enabled: '1', description: 'old tunnel', remote_gateway: '198.51.100.20', iketype: 'ikev2' },
          { uuid: 'conn-1', kind: 'connection', description: 'down', connected: false },
          { uuid: 'conn-2', kind: 'connection', description: 'up', connected: true },
        ]}
      />,
    );
    const status = (name: string) => within(screen.getByText(name).closest('tr') as HTMLElement);
    expect(status('old tunnel').getByText('GatewayVpnTab.status.unknown')).toBeInTheDocument();
    expect(status('down').getByText('GatewayVpnTab.status.disconnected')).toBeInTheDocument();
    expect(status('up').getByText('GatewayVpnTab.status.connected')).toBeInTheDocument();
  });

  it('lists IPsec SAs and policies under their names, and says pfSense does not report policies', () => {
    unsupported.reads = new Set();
    const sad = [{ connection: 'con1', state: 'ESTABLISHED', remote_host: '198.51.100.40' }];
    const { rerender } = render(<GatewayVpnTab {...props} ipsecStatusData={{ data: { vendor: 'pfsense', status: { sad, spd: [] } } }} />);
    expect(screen.getByText('GatewayVpnTab.ipsecStatus.sad')).toBeInTheDocument();
    expect(screen.getByText('ESTABLISHED')).toBeInTheDocument();
    expect(screen.getByText('GatewayVpnTab.ipsecStatus.spdNotReported')).toBeInTheDocument();
    expect(screen.queryByText('Sad')).not.toBeInTheDocument();
    rerender(<GatewayVpnTab {...props} ipsecStatusData={{ data: { vendor: 'opnsense', status: { sad: [], spd: [] } } }} />);
    expect(screen.getByText('GatewayVpnTab.ipsecStatus.noSas')).toBeInTheDocument();
    expect(screen.getByText('GatewayVpnTab.ipsecStatus.noPolicies')).toBeInTheDocument();
  });

  it('shows only the named sections and no add or delete where the gateway takes no config writes (MikroTik)', () => {
    unsupported.reads = new Set();
    render(
      <GatewayVpnTab
        {...props}
        sections={['wireguard', 'openvpn']}
        configWrites={false}
        wgServers={[{ id: 'wg-hq', name: 'wg-hq', listen_port: 13231 }]}
        ovpnInstances={[{ id: 'ovpn-server', description: 'NOC remote access', role: 'server', enabled: true }]}
        ovpnSessions={[{ id: '*8A', username: 'noc-oncall', connected_since: '2026-12-06T12:00:00Z' }]}
      />,
    );
    expect(screen.getByText('wg-hq')).toBeInTheDocument();
    expect(screen.queryByText('GatewayVpnTab.actions.server')).not.toBeInTheDocument();
    expect(screen.queryByText('GatewayVpnTab.actions.instance')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'common:delete' })).not.toBeInTheDocument();
    expect(screen.getByText('GatewayVpnTab.actions.kill')).toBeInTheDocument();
    expect(screen.queryByText('GatewayVpnTab.ipsec.title')).not.toBeInTheDocument();
    expect(screen.queryByText('GatewayVpnTab.rawStatus.title')).not.toBeInTheDocument();
    // A zoned (MikroTik) time is formatted, not printed as ISO.
    expect(screen.queryByText(/2026-12-06T12:00:00Z/)).not.toBeInTheDocument();
  });

  it('keeps the full VPN reply behind a disclosure, private keys hidden', () => {
    unsupported.reads = new Set();
    const { container, rerender } = render(
      <GatewayVpnTab {...props} vpn={{ wireguard: { servers: [{ name: 'wg0', pubkey: 'PUB', privkey: 'PRIVATE-KEY' }] } }} />,
    );
    expect(screen.getByText('GatewayVpnTab.rawStatus.title')).toBeInTheDocument();
    expect(screen.queryByText('GatewayVpnTab.rawStatus.unread')).not.toBeInTheDocument();
    const details = screen.getByText('GatewayVpnTab.rawStatus.show').closest('details');
    expect(details).not.toHaveAttribute('open');
    expect(details).toContainElement(container.querySelector('dl'));
    expect(container.textContent).not.toContain('PRIVATE-KEY');
    // A kind that was not read looks like one without tunnels: it is named (E1567).
    rerender(<GatewayVpnTab {...props} vpn={{ tunnels: { ipsec: {} }, unread: ['wireguard'] }} />);
    expect(screen.getByText('GatewayVpnTab.rawStatus.unread')).toBeInTheDocument();
  });

  it('counts one OpenVPN instance in the singular form', () => {
    unsupported.reads = new Set();
    render(<GatewayVpnTab {...props} ovpnInstances={[{ description: 'Remote access', role: 'server', enabled: true }]} />);
    expect(screen.getByText('GatewayVpnTab.openvpn.instanceCount:1|GatewayVpnTab.openvpn.sessionCount:0')).toBeInTheDocument();
  });
});
