// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * VPN fixtures for demo mode: a WireGuard hub-and-spoke from HQ to the branch
 * and the datacenter, a Tailscale overlay for remote admin, and a NetBird mesh
 * for the hypervisors. One tunnel is down, one certificate is close to expiry
 * and two routes overlap, so every VPN view has something to show.
 *
 * Typed against the generated backend schemas where the endpoint has one; the
 * dict endpoints use the frontend types that mirror app/api/v1/endpoints/vpn.py.
 */
import type { ApiSchemas as S } from '@/lib/api/generated';
import type {
  OverlayDiscoveryResult,
} from '@/lib/api/vpn';
import type {

  VPNAggregateMetrics,
  VPNCertExpiryResult,
  VPNDashboard,
  VPNEvent,
  VPNEventList,
  VPNHealthCheckRecord,
  VPNMetricsBucket,
  VPNReconnectStatus,
  VPNRouteConflictsResult,
} from '@/lib/api/types';
import { demoIds } from './identity';
import type { BrainVPNDiscovery, VPNPreflightResult } from '@/lib/api/types';


const iso = (minutesAgo = 0) => new Date(Date.now() - minutesAgo * 60_000).toISOString();
const GiB = 1024 ** 3;

// extra_data holds what the API writes there: the status sync's tunnel_reason (one of the fixed sentences in
// services/vpn_integration.py, here a wg-quick retry failing on the LTE branch's DNS) and down_alert_at.
export const vpnConnections: S['VPNConnectionResponse'][] = [
  { id: 'vpnc-wg-hq-br', name: 'HQ to Branch (wg0)', vpn_type: 'wireguard', status: 'connected', endpoint: 'br-gw.example.com', port: 51820, allowed_ips: ['10.30.0.0/16'], local_ip: '10.255.0.1', remote_ip: '10.255.0.2', connected_since: iso(60 * 24 * 9), last_handshake: iso(1), rx_bytes: 412 * GiB, tx_bytes: 188 * GiB, latency_ms: 18.4, organization_id: demoIds.org },
  { id: 'vpnc-wg-hq-dc', name: 'HQ to Datacenter (wg1)', vpn_type: 'wireguard', status: 'connected', endpoint: 'dc-fw.example.com', port: 51821, allowed_ips: ['10.50.0.0/16'], local_ip: '10.255.1.1', remote_ip: '10.255.1.2', connected_since: iso(60 * 24 * 31), last_handshake: iso(0), rx_bytes: 1_840 * GiB, tx_bytes: 2_210 * GiB, latency_ms: 6.2, organization_id: demoIds.org },
  { id: 'vpnc-wg-br-dc', name: 'Branch to Datacenter (wg2)', vpn_type: 'wireguard', status: 'error', endpoint: 'dc-fw.example.com', port: 51822, allowed_ips: ['10.50.0.0/16'], local_ip: '10.255.2.2', remote_ip: '10.255.2.1', last_handshake: iso(47), rx_bytes: 96 * GiB, tx_bytes: 71 * GiB, extra_data: { tunnel_reason: "The peer's endpoint host name does not resolve" }, organization_id: demoIds.org },
  { id: 'vpnc-ts', name: 'Tailscale (admin tailnet)', vpn_type: 'tailscale', status: 'connected', local_ip: '100.101.12.4', connected_since: iso(60 * 24 * 3), rx_bytes: 38 * GiB, tx_bytes: 12 * GiB, latency_ms: 24.9, organization_id: demoIds.org },
  { id: 'vpnc-nb', name: 'NetBird (hypervisor mesh)', vpn_type: 'netbird', status: 'connected', local_ip: '100.92.0.10', netbird_management_url: 'https://netbird.example.com', connected_since: iso(60 * 24 * 12), rx_bytes: 220 * GiB, tx_bytes: 204 * GiB, latency_ms: 4.8, organization_id: demoIds.org },
  { id: 'vpnc-ovpn', name: 'Contractor access (OpenVPN)', vpn_type: 'openvpn', status: 'disconnected', endpoint: 'vpn.example.com', port: 1194, openvpn_protocol: 'udp', openvpn_config_path: '/etc/openvpn/contractors.conf', rx_bytes: 0, tx_bytes: 0, organization_id: demoIds.org },
];

const connected = vpnConnections.filter((c) => c.status === 'connected');
const sum = (k: 'rx_bytes' | 'tx_bytes') => vpnConnections.reduce((n, c) => n + (c[k] ?? 0), 0);

export const vpnStatusSummary: S['VPNStatusSummaryResponse'] = {
  total_connections: vpnConnections.length,
  connected: connected.length,
  disconnected: vpnConnections.filter((c) => c.status === 'disconnected').length,
  error: vpnConnections.filter((c) => c.status === 'error').length,
  tailscale_connected: true,
  wireguard_tunnels: 3,
  total_peers: 14,
  total_rx_bytes: sum('rx_bytes'),
  total_tx_bytes: sum('tx_bytes'),
};

export const vpnDashboard: VPNDashboard = {
  active_connections: connected.length,
  healthy_pct: Math.round((connected.length / vpnConnections.length) * 100),
  avg_latency_ms: 12.3,
  total_rx_bytes: sum('rx_bytes'),
  total_tx_bytes: sum('tx_bytes'),
  active_tunnels: 2,
  error_tunnels: 1,
  vpn_alerts: 2,
  sites_with_vpn: 3,
  sites_healthy: 2,
};

export const vpnAggregateMetrics: VPNAggregateMetrics = {
  total_rx_bytes: sum('rx_bytes'),
  total_tx_bytes: sum('tx_bytes'),
  avg_latency_ms: 12.3,
  connection_count: vpnConnections.length,
  by_provider: {
    wireguard: { count: 3, rx_bytes: 2_348 * GiB, tx_bytes: 2_469 * GiB, avg_latency_ms: 12.3 },
    tailscale: { count: 1, rx_bytes: 38 * GiB, tx_bytes: 12 * GiB, avg_latency_ms: 24.9 },
    netbird: { count: 1, rx_bytes: 220 * GiB, tx_bytes: 204 * GiB, avg_latency_ms: 4.8 },
    openvpn: { count: 1, rx_bytes: 0, tx_bytes: 0, avg_latency_ms: null },
  },
};

const tsNode = (
  name: string,
  ip: string,
  os: string,
  online: boolean,
  extra: Partial<S['TailscaleNodeResponse']> = {},
): S['TailscaleNodeResponse'] => ({
  id: `ts-${name}`,
  name,
  hostname: name,
  dns_name: `${name}.tailnet.example.test`,
  tailscale_ip: ip,
  tailscale_ips: [ip],
  os,
  online,
  status: online ? 'online' : 'offline',
  tags: ['tag:infra'],
  direct: online,
  is_exit_node: false,
  ...extra,
});

export const tailscaleNodes: S['TailscaleNodeResponse'][] = [
  tsNode('freesdn', '100.101.12.4', 'linux', true),
  tsNode('hq-fw-01', '100.101.12.10', 'freebsd', true, { advertised_routes: ['10.10.0.0/16'], is_exit_node: true }),
  tsNode('br-gw-01', '100.101.12.11', 'linux', true, { advertised_routes: ['10.30.0.0/16'] }),
  tsNode('dc-fw-01', '100.101.12.12', 'freebsd', true, { advertised_routes: ['10.50.0.0/16'] }),
  tsNode('pve-node-01', '100.101.12.20', 'linux', true),
  tsNode('noc-laptop-07', '100.101.12.31', 'windows', true, { tags: ['tag:admin'], relay: 'fra' , direct: false }),
  tsNode('oncall-phone', '100.101.12.32', 'iOS', false, { tags: ['tag:admin'] }),
];

export const tailscaleStatus: S['TailscaleStatusResponse'] = {
  connected: true,
  backend_state: 'Running',
  tailnet_name: 'example.com',
  magic_dns_suffix: 'tailnet.example.test',
  magic_dns_enabled: true,
  has_exit_node: true,
  self_node: tailscaleNodes[0],
  peers: tailscaleNodes.slice(1),
  peer_count: tailscaleNodes.length - 1,
};

export const tailscaleSetupStatus: S['TailscaleSetupStatusResponse'] = {
  state: 'connected',
  message: 'Connected to the example.com tailnet',
  installed: true,
  daemon_running: true,
  authenticated: true,
  connected: true,
  version: '1.90.4',
  hostname: 'freesdn',
  tailscale_ip: '100.101.12.4',
  tailscale_ips: ['100.101.12.4'],
  tailnet: 'example.com',
  magic_dns_suffix: 'tailnet.example.test',
  magic_dns_enabled: true,
  online: true,
  os: 'linux',
  peer_count: tailscaleNodes.length - 1,
};

export const netbirdPeers: S['NetbirdPeerResponse'][] = [
  { id: 'nb-pve-01', name: 'pve-node-01', hostname: 'pve-node-01', ip: '100.92.0.21', status: 'connected', direct: true, last_handshake: iso(0), routes: ['10.50.20.0/24'] },
  { id: 'nb-pve-02', name: 'pve-node-02', hostname: 'pve-node-02', ip: '100.92.0.22', status: 'connected', direct: true, last_handshake: iso(1), routes: [] },
  { id: 'nb-pve-03', name: 'pve-node-03', hostname: 'pve-node-03', ip: '100.92.0.23', status: 'connected', direct: false, relay: 'relay.netbird.example.com', last_handshake: iso(2), routes: [] },
  { id: 'nb-truenas', name: 'truenas-dc-01', hostname: 'truenas-dc-01', ip: '100.92.0.30', status: 'idle', direct: false, routes: [] },
];

export const netbirdStatus: S['NetbirdStatusResponse'] = {
  connected: true,
  management_state: 'Connected',
  signal_state: 'Connected',
  management_url: 'https://netbird.example.com',
  self_ip: '100.92.0.10',
  fqdn: 'freesdn.netbird.example.com',
  interface: 'wt0',
  peers: netbirdPeers,
  peer_count: netbirdPeers.length,
  connected_peers: netbirdPeers.filter((p) => p.status === 'connected').length,
};

export const vpnTemplates: S['VPNTunnelTemplateResponse'][] = [
  { id: 'vtpl-wg-hub', organization_id: demoIds.org, name: 'WireGuard hub and spoke (HQ hub)', vpn_type: 'wireguard', topology: 'hub_spoke', config_template: { persistent_keepalive: 25, listen_port_base: 51820 }, default_subnets: ['10.255.0.0/16'], mtu: 1420, mss_clamp: 1380, created_at: iso(60 * 24 * 60), updated_at: iso(60 * 24 * 14) },
  { id: 'vtpl-ipsec-p2p', organization_id: demoIds.org, name: 'IPsec site to site (IKEv2, AES-GCM)', vpn_type: 'ipsec', topology: 'point_to_point', config_template: { ike_version: 2, proposal: 'aes256gcm16-prfsha384-ecp384', dpd_seconds: 30 }, default_subnets: [], mtu: 1400, mss_clamp: 1360, created_at: iso(60 * 24 * 90), updated_at: iso(60 * 24 * 90) },
  { id: 'vtpl-wg-mesh', organization_id: demoIds.org, name: 'WireGuard full mesh (lab)', vpn_type: 'wireguard', topology: 'full_mesh', config_template: { persistent_keepalive: 15 }, default_subnets: ['10.254.0.0/16'], mtu: null, mss_clamp: null, created_at: iso(60 * 24 * 7), updated_at: iso(60 * 24 * 7) },
];

export const vpnTunnels: S['SiteToSiteTunnelResponse'][] = [
  { id: 'vpn-s2s-hq-br', organization_id: demoIds.org, template_id: 'vtpl-wg-hub', site_a_id: demoIds.hq, site_b_id: demoIds.branch, gateway_a_device_id: 'dev-fw-hq', gateway_b_device_id: 'dev-unifi-gw-branch', status: 'active', config_a: { interface: 'wg0', address: '10.255.0.1/30', listen_port: 51820 }, config_b: { interface: 'wg0', address: '10.255.0.2/30', endpoint: 'hq-fw.example.com:51820' }, provisioned_at: iso(60 * 24 * 40), last_health_check: iso(1), error_message: null, health_check: 'handshake', created_at: iso(60 * 24 * 41), updated_at: iso(1) },
  { id: 'vpn-s2s-hq-dc', organization_id: demoIds.org, template_id: 'vtpl-wg-hub', site_a_id: demoIds.hq, site_b_id: demoIds.dc, gateway_a_device_id: 'dev-fw-hq', gateway_b_device_id: 'dev-fw-dc-01', status: 'active', config_a: { interface: 'wg1', address: '10.255.1.1/30', listen_port: 51821 }, config_b: { interface: 'wg0', address: '10.255.1.2/30', endpoint: 'hq-fw.example.com:51821' }, provisioned_at: iso(60 * 24 * 60), last_health_check: iso(1), error_message: null, health_check: 'handshake', created_at: iso(60 * 24 * 61), updated_at: iso(1) },
  { id: 'vpn-s2s-br-dc', organization_id: demoIds.org, template_id: 'vtpl-wg-hub', site_a_id: demoIds.branch, site_b_id: demoIds.dc, gateway_a_device_id: 'dev-gw-br-lte', gateway_b_device_id: 'dev-fw-dc-01', status: 'error', config_a: { interface: 'wg2', address: '10.255.2.2/30' }, config_b: { interface: 'wg2', address: '10.255.2.1/30', listen_port: 51822 }, provisioned_at: iso(60 * 24 * 5), last_health_check: iso(2), error_message: 'No handshake for 47 minutes: the LTE backup link changed its public address', health_check: 'handshake', created_at: iso(60 * 24 * 5), updated_at: iso(2) },
];

const siteConfigBase = { organization_id: demoIds.org, enabled: true, auto_connect: true, health_check_interval: 60 };

export const siteVpnConfigs: Record<string, S['SiteVPNConfigResponse'][]> = {
  [demoIds.hq]: [
    { ...siteConfigBase, id: 'svc-hq-wg', site_id: demoIds.hq, vpn_type: 'wireguard', priority: 1, is_primary: true, vpn_source: 'manual', wireguard_interface: 'wg0', wireguard_endpoint: 'hq-fw.example.com:51820', vpn_endpoint: 'hq-fw.example.com', vpn_port: 51820, wireguard_allowed_ips: ['10.30.0.0/16', '10.50.0.0/16'], health_check_ip: '10.10.0.1', local_subnets: ['10.10.0.0/16'], remote_subnets: ['10.30.0.0/16', '10.50.0.0/16'], status: 'connected', last_health_check: iso(1), created_at: iso(60 * 24 * 41), updated_at: iso(1) },
    { ...siteConfigBase, id: 'svc-hq-ts', site_id: demoIds.hq, vpn_type: 'tailscale', priority: 2, is_primary: false, vpn_source: 'agent_provision', tailscale_node: 'hq-fw-01', tailscale_hostname: 'hq-fw-01.tailnet.example.test', tailscale_tags: ['tag:infra'], health_check_ip: '100.101.12.10', status: 'connected', last_health_check: iso(1), created_at: iso(60 * 24 * 20), updated_at: iso(1) },
  ],
  [demoIds.branch]: [
    { ...siteConfigBase, id: 'svc-br-wg', site_id: demoIds.branch, vpn_type: 'wireguard', priority: 1, is_primary: true, vpn_source: 'brain_import', controller_id: demoIds.unifi, wireguard_interface: 'wg0', wireguard_endpoint: 'br-gw.example.com:51820', vpn_endpoint: 'br-gw.example.com', vpn_port: 51820, wireguard_allowed_ips: ['10.10.0.0/16'], health_check_ip: '10.30.0.1', local_subnets: ['10.30.0.0/16'], remote_subnets: ['10.10.0.0/16'], status: 'connected', last_config_sync: iso(15), last_health_check: iso(1), created_at: iso(60 * 24 * 41), updated_at: iso(1) },
    { ...siteConfigBase, id: 'svc-br-lte', site_id: demoIds.branch, vpn_type: 'wireguard', priority: 2, is_primary: false, vpn_source: 'manual', wireguard_interface: 'wg2', wireguard_endpoint: 'dc-fw.example.com:51822', vpn_endpoint: 'dc-fw.example.com', vpn_port: 51822, wireguard_allowed_ips: ['10.50.0.0/16'], health_check_ip: '10.50.0.1', local_subnets: ['10.30.0.0/16'], remote_subnets: ['10.50.0.0/16'], status: 'error', last_health_check: iso(2), created_at: iso(60 * 24 * 5), updated_at: iso(2) },
  ],
  [demoIds.dc]: [
    { ...siteConfigBase, id: 'svc-dc-wg', site_id: demoIds.dc, vpn_type: 'wireguard', priority: 1, is_primary: true, vpn_source: 'manual', wireguard_interface: 'wg0', wireguard_endpoint: 'dc-fw.example.com:51821', vpn_endpoint: 'dc-fw.example.com', vpn_port: 51821, wireguard_allowed_ips: ['10.10.0.0/16', '10.30.0.0/16'], health_check_ip: '10.50.0.1', local_subnets: ['10.50.0.0/16'], remote_subnets: ['10.10.0.0/16'], status: 'connected', last_health_check: iso(1), created_at: iso(60 * 24 * 61), updated_at: iso(1) },
    { ...siteConfigBase, id: 'svc-dc-ovpn', site_id: demoIds.dc, vpn_type: 'openvpn', priority: 3, is_primary: false, vpn_source: 'manual', openvpn_mode: 'server', openvpn_protocol: 'udp', openvpn_config_path: '/etc/openvpn/contractors.conf', vpn_endpoint: 'vpn.example.com', vpn_port: 1194, cert_expires_at: iso(-60 * 24 * 12), cert_metadata: { subject: 'CN=vpn.example.com', issuer: 'CN=Example Internal CA' }, status: 'disconnected', created_at: iso(60 * 24 * 200), updated_at: iso(60 * 24 * 2) },
  ],
};

/** GET /vpn/brain/{controller}/servers: the VPN servers that a site's gateway has. The firewall at HQ has two. */
export function brainVpnServers(c: { id: string; name: string; controller_type: string; site_id: string }): BrainVPNDiscovery {
  const firewall = c.id === demoIds.opnsense;
  return {
    controller_id: c.id, controller_name: c.name, controller_type: c.controller_type, site_id: c.site_id,
    openvpn: firewall ? [{ id: 'ovpns1', description: 'Staff remote access', protocol: 'udp', port: '1194', mode: 'server', status: 'ok', dev_type: 'tun' }] : [],
    wireguard: firewall ? [{ id: 'wg0', name: 'wg0', listen_port: 51820 }] : [],
    ipsec: [],
  };
}

export function siteVpnConfigList(siteId: string): { configs: S['SiteVPNConfigResponse'][]; total: number } {
  const configs = siteVpnConfigs[siteId] ?? [];
  return { configs, total: configs.length };
}

export function primarySiteVpnConfig(siteId: string): S['SiteVPNConfigResponse'] | null {
  return (siteVpnConfigs[siteId] ?? []).find((c) => c.is_primary) ?? null;
}

/**
 * POST /vpn/preflight/site/{id}: the reachability check reads the site's primary configuration, so the banner agrees
 * with the configuration cards below it. A site with no VPN is reached directly (skipped).
 */
export function sitePreflight(siteId: string): VPNPreflightResult {
  const primary = primarySiteVpnConfig(siteId);
  if (!primary) return { reachable: true, vpn_type: null, latency_ms: null, vpn_status: null, error: null, skipped: true };
  const up = primary.status === 'connected';
  return {
    reachable: up,
    vpn_type: primary.vpn_type,
    latency_ms: up ? 14 : null,
    vpn_status: primary.status ?? null,
    error: up ? null : `No reply from ${primary.health_check_ip ?? 'the health check address'} over ${primary.vpn_type}`,
    skipped: false,
  };
}

const evt = (
  i: number,
  minutesAgo: number,
  event_type: string,
  severity: VPNEvent['severity'],
  title: string,
  site_id: string | null,
  ids: { connection_id?: string; tunnel_id?: string } = {},
): VPNEvent => ({
  id: `vpn-evt-${String(i).padStart(3, '0')}`,
  organization_id: demoIds.org,
  site_id,
  connection_id: ids.connection_id ?? null,
  tunnel_id: ids.tunnel_id ?? null,
  event_type,
  severity,
  title,
  details: {},
  source: 'health_monitor',
  actor_id: null,
  created_at: iso(minutesAgo),
});

export const vpnEvents: VPNEvent[] = [
  evt(1, 2, 'tunnel.health.failed', 'error', 'Branch to Datacenter: no handshake for 47 minutes', demoIds.branch, { tunnel_id: 'vpn-s2s-br-dc', connection_id: 'vpnc-wg-br-dc' }),
  evt(2, 47, 'tunnel.down', 'critical', 'Branch to Datacenter tunnel went down', demoIds.branch, { tunnel_id: 'vpn-s2s-br-dc' }),
  evt(3, 50, 'wan.failover', 'warning', 'BR-LTE-GW-01 switched to its LTE uplink', demoIds.branch),
  evt(5, 60 * 6, 'cert.expiring', 'warning', 'Contractor OpenVPN server certificate expires in 12 days', demoIds.dc),
  evt(6, 60 * 9, 'route.conflict', 'warning', '10.50.20.0/24 is announced by both NetBird and WireGuard', demoIds.dc),
  evt(7, 60 * 26, 'tunnel.recovered', 'info', 'HQ to Datacenter tunnel recovered after 3 minutes', demoIds.dc, { tunnel_id: 'vpn-s2s-hq-dc' }),
  evt(8, 60 * 27, 'tunnel.health.degraded', 'warning', 'HQ to Datacenter latency above 150 ms', demoIds.dc, { tunnel_id: 'vpn-s2s-hq-dc' }),
  evt(9, 60 * 50, 'peer.joined', 'info', 'noc-laptop-07 joined the admin tailnet', demoIds.hq, { connection_id: 'vpnc-ts' }),
  evt(10, 60 * 72, 'key.rotated', 'info', 'WireGuard keys rotated on wg0 (HQ to Branch)', demoIds.hq, { connection_id: 'vpnc-wg-hq-br' }),
];

export function vpnEventList(q: Record<string, unknown>): VPNEventList {
  let events = vpnEvents;
  if (q.severity) events = events.filter((e) => e.severity === q.severity);
  if (q.site_id) events = events.filter((e) => e.site_id === q.site_id);
  return { events, total: events.length };
}

export const vpnEventSummary = {
  total: vpnEvents.length,
  by_severity: { info: 4, warning: 4, error: 1, critical: 1 },
  by_type: Object.fromEntries(
    [...new Set(vpnEvents.map((e) => e.event_type))].map((t) => [t, vpnEvents.filter((e) => e.event_type === t).length]),
  ),
};

export const vpnRouteConflicts: VPNRouteConflictsResult = {
  conflicts: [
    { subnet: '10.50.20.0/24', source_a: 'NetBird peer pve-node-01', source_b: 'WireGuard wg1 (HQ to Datacenter)', source_a_type: 'netbird', source_b_type: 'wireguard', severity: 'warning', overlap_type: 'subset' },
  ],
  total: 1,
  scanned_sources: 11,
};

export const vpnExpiringCerts: VPNCertExpiryResult = {
  certs: [
    { config_id: 'svc-dc-ovpn', site_id: demoIds.dc, site_name: 'Datacenter', vpn_type: 'openvpn', cert_subject: 'CN=vpn.example.com', expires_at: iso(-60 * 24 * 12), days_remaining: 12, severity: 'warning' },
  ],
  total: 1,
};

export const vpnSubnets: S['VPNSubnetResponse'][] = [
  { subnet: '10.10.0.0/16', via: 'wireguard', interface: 'wg0', node: 'hq-fw-01', direct: true },
  { subnet: '10.30.0.0/16', via: 'wireguard', interface: 'wg0', node: 'br-gw-01', direct: true },
  { subnet: '10.50.0.0/16', via: 'wireguard', interface: 'wg1', node: 'dc-fw-01', direct: true },
  { subnet: '10.50.20.0/24', via: 'netbird', interface: 'wt0', node: 'pve-node-01', direct: true },
];

export const vpnDiscovery: OverlayDiscoveryResult = {
  devices: [
    { source: 'tailscale', hostname: 'hq-fw-01', magic_dns: 'hq-fw-01.tailnet.example.test', address: '100.101.12.10', online: true, os: 'freebsd', tags: ['tag:infra'], suggested_type: 'firewall', confidence: 'high', already_adopted: true, adopted_device_id: 'dev-fw-hq' },
    { source: 'tailscale', hostname: 'dc-fw-01', magic_dns: 'dc-fw-01.tailnet.example.test', address: '100.101.12.12', online: true, os: 'freebsd', tags: ['tag:infra'], suggested_type: 'firewall', confidence: 'high', already_adopted: true, adopted_device_id: 'dev-fw-dc-01' },
    { source: 'tailscale', hostname: 'pve-node-01', magic_dns: 'pve-node-01.tailnet.example.test', address: '100.101.12.20', online: true, os: 'linux', tags: ['tag:infra'], suggested_type: 'hypervisor', confidence: 'medium', already_adopted: false, adopted_device_id: null },
    { source: 'netbird', hostname: 'truenas-dc-01', magic_dns: 'truenas-dc-01.netbird.example.com', address: '100.92.0.30', online: true, os: 'linux', tags: [], suggested_type: 'storage', confidence: 'medium', already_adopted: false, adopted_device_id: null },
    { source: 'netbird', hostname: 'lab-switch-test', magic_dns: 'lab-switch-test.netbird.example.com', address: '100.92.0.41', online: false, os: 'linux', tags: [], suggested_type: 'unknown', confidence: 'low', already_adopted: false, adopted_device_id: null },
  ],
  count: 5,
  mode: 'sidecar',
};

/** Health history for a connection or tunnel: 24 hourly checks, the broken link down for the last one. */
export function vpnHealthHistory(id: string, siteId: string | null = null): VPNHealthCheckRecord[] {
  const broken = id.includes('br-dc');
  return Array.from({ length: 24 }, (_, i) => {
    const down = broken && i < 1;
    return {
      id: `${id}-hc-${i}`,
      time: iso(i * 60),
      connection_id: id.startsWith('vpnc-') ? id : null,
      tunnel_id: id.startsWith('vpn-s2s-') ? id : null,
      site_id: siteId,
      is_healthy: !down,
      latency_ms: down ? null : 6 + ((i * 7) % 13),
      status: down ? 'error' : 'connected',
      error_message: down ? 'No handshake for 47 minutes' : null,
      rx_bytes: down ? 0 : 1_200_000_000 - i * 9_000_000,
      tx_bytes: down ? 0 : 640_000_000 - i * 5_000_000,
      peer_count: 1,
    };
  });
}

/** Hourly bandwidth and latency buckets for one connection. */
export function vpnMetricBuckets(id: string, hours = 24): VPNMetricsBucket[] {
  const broken = id.includes('br-dc');
  return Array.from({ length: hours }, (_, i) => {
    const h = hours - 1 - i;
    const business = ((new Date(Date.now() - h * 3_600_000).getUTCHours() + 18) % 24) >= 8;
    const down = broken && h < 1;
    return {
      time: new Date(Date.now() - h * 3_600_000).toISOString().slice(0, 13) + ':00:00Z',
      avg_latency_ms: down ? null : 8 + (i % 5),
      max_latency_ms: down ? null : 14 + (i % 7) * 3,
      rx_bytes_delta: down ? 0 : (business ? 2_400_000_000 : 600_000_000) + i * 13_000_000,
      tx_bytes_delta: down ? 0 : (business ? 1_100_000_000 : 280_000_000) + i * 7_000_000,
      health_pct: down ? 0 : 100,
    };
  });
}

export function vpnReconnectStatus(id: string): VPNReconnectStatus {
  const broken = id.includes('br-dc');
  return {
    connection_id: id,
    attempt_count: broken ? 4 : 0,
    max_attempts: 10,
    next_retry_at: broken ? iso(-3) : null,
    backoff_seconds: broken ? 240 : 0,
    state: broken ? 'retrying' : 'idle',
    last_error: broken ? 'No handshake for 47 minutes' : null,
  };
}
