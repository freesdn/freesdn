// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo OpenWrt gateway (HQ-ANNEX-GW-01, a GL-MT6000 on OpenWrt 24.10.0, the `dev-gw-hq-annex` device) as the
 * OpenWrt page reads it: ``/gateway-openwrt/{id}/<read>`` answers ``{controller_id, items, fetched_at}`` (and
 * ``{controller_id, info, fetched_at}`` for device-info) with the row keys the adapter sends
 * (``backend/app/adapters/openwrt/adapter.py``, ``backend/app/services/adapter_openwrt.py``). Its fw4 address sets
 * answer through the shared ``/firewall/gateways/{id}/aliases`` read (fixtures.ts). Addresses are documentation
 * ranges and 10.x; MACs are 02: locally administered; names are .example.com / generic.
 */
export const OPENWRT_DEMO_GATEWAY_ID = 'e0000009-0000-4000-8000-000000000001';

const FETCHED_AT = new Date().toISOString();
const mac = (n: number) => `02:00:00:13:01:${n.toString(16).padStart(2, '0').toUpperCase()}`;

const deviceInfo = {
  hostname: 'hq-annex-gw',
  model: 'GL.iNet GL-MT6000',
  version: '24.10.0',
  kernel: '6.6.73',
  uptime: 3_186_000,
  memory: { total: 1_026_093_056, free: 512_884_736, available: 574_619_648, cached: 78_258_176, buffered: 4_194_304 },
  load: [0.12, 0.09, 0.08],
};

const iface = (
  name: string, device: string, proto: string, ipv4: string | null, mask: number | null, gw: string | null,
  macN: number, rx: number, tx: number, extra: Record<string, unknown> = {},
) => ({
  name, device, status: 'up', enabled: true, proto,
  ipv4_address: ipv4, ipv4_subnet: mask, ipv4_gateway: gw, ipv6_address: null,
  mac_address: mac(macN), mtu: 1500,
  is_wan: name === 'wan', is_lan: name === 'lan', is_bridge: device.startsWith('br-'),
  dns_servers: name === 'wan' ? ['198.51.100.53'] : [],
  rx_bytes: rx, tx_bytes: tx, rx_packets: Math.round(rx / 900), tx_packets: Math.round(tx / 900),
  link_type: device.startsWith('br-') ? 'bridge' : 'ethernet',
  ...extra,
});

const interfaces = [
  iface('lan', 'br-lan', 'static', '10.10.0.6', 24, null, 1, 418_220_331_004, 96_114_877_201),
  iface('wan', 'eth1', 'static', '198.51.100.34', 29, '198.51.100.33', 2, 512_009_114_330, 402_771_908_112),
  iface('guest', 'br-guest', 'static', '10.10.50.1', 24, null, 3, 22_118_004_771, 61_440_118_009),
  { ...iface('iot', 'br-iot', 'static', '10.10.60.1', 24, null, 4, 1_204_118_337, 884_201_009), status: 'down', enabled: false },
];

const rule = (n: number, name: string, src: string, dest: string, target: string, proto: string, extra: Record<string, unknown> = {}) => ({
  id: `cfg0${n}92bd`, uci_name: `cfg0${n}92bd`, name, enabled: true, target, src, dest,
  src_ip: '', dest_ip: '', src_port: '', dest_port: '', proto, family: '', description: name, ...extra,
});

const firewallRules = [
  rule(1, 'Allow-DHCP-Renew', 'wan', '', 'ACCEPT', 'udp', { dest_port: '68', family: 'ipv4' }),
  rule(2, 'Allow-Ping', 'wan', '', 'ACCEPT', 'icmp', { family: 'ipv4' }),
  rule(3, 'Guest-DNS-DHCP', 'guest', '', 'ACCEPT', 'tcp udp', { dest_port: '53 67' }),
  rule(4, 'Block-Guest-to-LAN', 'guest', 'lan', 'REJECT', 'all'),
  rule(5, 'Allow-Annex-Admins-SSH', 'lan', '', 'ACCEPT', 'tcp', { dest_port: '22', src_ip: '10.10.0.0/24' }),
  { ...rule(6, 'IoT-to-NTP', 'iot', 'wan', 'ACCEPT', 'udp', { dest_port: '123' }), enabled: false },
];

const portForwards = [
  {
    id: 'cfg0a9e4f', uci_name: 'cfg0a9e4f', name: 'Annex-Signage-HTTPS', enabled: true,
    interface: 'wan', protocol: 'tcp', source_net: '', source_port: '', destination_port: '8443',
    target_ip: '10.10.0.41', target_port: '443',
    src_ip: '', src_port: '', src_dport: '8443', dest_ip: '10.10.0.41', dest_port: '443',
    description: 'Annex-Signage-HTTPS',
  },
];

const rawLeases: { mac_address: string; ip_address: string; hostname: string; expires: number | false }[] = [
  { mac_address: mac(0x21), ip_address: '10.10.0.41', hostname: 'annex-signage-01', expires: 38_211 },
  { mac_address: mac(0x22), ip_address: '10.10.0.52', hostname: 'annex-printer', expires: 41_008 },
  { mac_address: mac(0x23), ip_address: '10.10.50.118', hostname: 'guest-laptop', expires: 2_904 },
  { mac_address: mac(0x24), ip_address: '10.10.50.131', hostname: '', expires: 6_120 },
  { mac_address: mac(0x25), ip_address: '10.10.0.60', hostname: 'annex-ap-01', expires: false },
  { mac_address: mac(0x26), ip_address: '10.10.50.144', hostname: 'guest-phone', expires: 0 },
];

// As the adapter sends them since bcc0a18fb: luci-rpc's `expires` (seconds left, 0 = run out, false = never) plus
// `expires_in`, `expires_at` and `status`.
const dhcpLeases = rawLeases.map((l) => {
  const left = typeof l.expires === 'number' ? l.expires : null;
  return {
    ...l,
    expires_in: left === null ? null : Math.max(0, left),
    expires_at: left && left > 0 ? new Date(Date.now() + left * 1000).toISOString() : null,
    status: left === 0 ? 'expired' : 'active',
  };
});

const dhcpStatic = [
  { id: 'cfg0c11d2', uci_name: 'cfg0c11d2', mac_address: mac(0x21), ip_address: '10.10.0.41', hostname: 'annex-signage-01', dns: true, description: 'annex-signage-01' },
  { id: 'cfg0d34e1', uci_name: 'cfg0d34e1', mac_address: mac(0x22), ip_address: '10.10.0.52', hostname: 'annex-printer', dns: true, description: 'annex-printer' },
];

const arp = [
  { ip_address: '10.10.0.1', mac_address: '02:00:00:00:10:01', hostname: '', interface: 'br-lan', state: 'REACHABLE', permanent: false },
  { ip_address: '10.10.0.41', mac_address: mac(0x21), hostname: '', interface: 'br-lan', state: 'REACHABLE', permanent: false },
  { ip_address: '10.10.0.52', mac_address: mac(0x22), hostname: '', interface: 'br-lan', state: 'STALE', permanent: false },
  { ip_address: '10.10.50.118', mac_address: mac(0x23), hostname: '', interface: 'br-guest', state: 'REACHABLE', permanent: false },
  { ip_address: '198.51.100.33', mac_address: '02:00:00:13:02:01', hostname: '', interface: 'eth1', state: 'REACHABLE', permanent: false },
];

/** The gateway's fw4 address sets, as ``get_aliases`` sends them. */
export const openwrtDemoAliases = [
  { id: 'cfg0e8a71', uci_name: 'cfg0e8a71', name: 'annex_admins', match: 'src_net', family: 'ipv4', enabled: true, entries: ['10.10.0.20', '10.10.0.21', '10.10.0.22'], description: 'Workstations allowed to manage the annex router' },
  { id: 'cfg0f2b93', uci_name: 'cfg0f2b93', name: 'signage_hosts', match: 'dest_ip', family: 'ipv4', enabled: true, entries: ['10.10.0.41'], description: '' },
  { id: 'cfg10c4d5', uci_name: 'cfg10c4d5', name: 'blocked_v6', match: 'src_net', family: 'ipv6', enabled: false, entries: ['2001:db8:4c::/48'], description: 'Held for review' },
];

const list = (items: unknown[]) => ({ controller_id: OPENWRT_DEMO_GATEWAY_ID, items, count: items.length, fetched_at: FETCHED_AT });

const READS: Record<string, () => unknown> = {
  'device-info': () => ({ controller_id: OPENWRT_DEMO_GATEWAY_ID, info: deviceInfo, fetched_at: FETCHED_AT }),
  interfaces: () => list(interfaces),
  'firewall-rules': () => list(firewallRules),
  'port-forwards': () => list(portForwards),
  'dhcp-leases': () => list(dhcpLeases),
  'dhcp-static-mappings': () => list(dhcpStatic),
  'arp-table': () => list(arp),
};

/** ``/gateway-openwrt/{id}/<read>`` for the demo gateway; undefined for anything else. */
export function openwrtRead(id: string, read: string): unknown {
  if (id !== OPENWRT_DEMO_GATEWAY_ID) return undefined;
  return READS[read]?.();
}
