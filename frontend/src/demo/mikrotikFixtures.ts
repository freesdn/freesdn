// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo MikroTik (dc-edge-ccr, a CCR2004-1G-12S+2XS on RouterOS 7.16.2) as its RouterOS panels read it:
 * ``/gateway-mikrotik-<domain>/{id}/...`` answers RouterOS REST rows as the backend passes them through
 * (``src/lib/api/mikrotik.ts`` types): kebab-case keys, ``.id`` as ``*N``, and every value a string, booleans
 * included ("true"/"false"), as RouterOS REST answers them. Matches the gateway fixtures in fixtures.ts (its
 * interfaces, filter and NAT rules). Addresses are documentation ranges and 10.x; MACs are 02: locally
 * administered.
 */
import { firewallDemoIds } from './fixtures';

const FETCHED_AT = '2026-06-07T14:29:41Z';
const mac = (n: number) => `02:00:00:00:20:${n.toString(16).padStart(2, '0').toUpperCase()}`;

// The CCR2004-1G-12S+2XS ports: one copper, twelve SFP+ and two SFP28.
const ethernet = [
  { name: 'ether1', running: 'true', comment: 'OOB management', rx: 8_210_331_004, tx: 1_022_410_877 },
  { name: 'sfp-sfpplus1', running: 'true', comment: 'Upstream A (transit)', rx: 41_882_109_331_200, tx: 18_220_431_998_112 },
  { name: 'sfp-sfpplus2', running: 'true', comment: 'Upstream B (transit)', rx: 9_118_220_004_100, tx: 4_410_877_201_009 },
  { name: 'sfp-sfpplus3', running: 'false', comment: 'Reserved: third upstream', rx: 0, tx: 0 },
  ...Array.from({ length: 9 }, (_, i) => ({ name: `sfp-sfpplus${i + 4}`, running: 'false', comment: '', rx: 0, tx: 0 })),
  { name: 'sfp28-1', running: 'true', comment: 'DC core A', rx: 22_114_009_871_334, tx: 39_002_118_744_201 },
  { name: 'sfp28-2', running: 'true', comment: 'DC core B', rx: 21_908_771_002_118, tx: 38_771_400_119_877 },
].map((p, i) => ({
  '.id': `*${(i + 1).toString(16).toUpperCase()}`,
  name: p.name,
  'default-name': p.name,
  // ether1, sfp-sfpplus1 and 2 keep the MACs of the gateway's interfaces fixture (:04, :02, :03).
  'mac-address': mac(({ ether1: 4, 'sfp-sfpplus1': 2, 'sfp-sfpplus2': 3 } as Record<string, number>)[p.name] ?? i + 4),
  mtu: '1500',
  l2mtu: p.name === 'ether1' ? '1568' : '1584',
  disabled: 'false',
  running: p.running,
  'rx-byte': String(p.rx),
  'tx-byte': String(p.tx),
  'rx-packet': String(Math.round(p.rx / 900)),
  'tx-packet': String(Math.round(p.tx / 900)),
  ...(p.comment ? { comment: p.comment } : {}),
}));

const bridges = [
  {
    '.id': '*14', name: 'bridge-dc', 'mac-address': mac(0x30), protocol: 'rstp', mtu: 'auto', 'actual-mtu': '1500',
    disabled: 'false', running: 'true', 'vlan-filtering': 'true', comment: 'DC core LAG members, VLAN aware',
  },
];

const vlans = [
  { '.id': '*15', name: 'vlan10-servers', type: 'vlan', 'mac-address': mac(0x30), mtu: '1500', disabled: 'false', running: 'true', comment: 'Server VLAN' },
  { '.id': '*16', name: 'vlan99-mgmt', type: 'vlan', 'mac-address': mac(0x30), mtu: '1500', disabled: 'false', running: 'true', comment: 'Jump network' },
];

const interfaceList = [
  ...ethernet.map((e) => ({ '.id': e['.id'], name: e.name, type: 'ether', 'mac-address': e['mac-address'], mtu: e.mtu, disabled: e.disabled, running: e.running, ...(e.comment ? { comment: e.comment } : {}) })),
  ...bridges.map((b) => ({ '.id': b['.id'], name: b.name, type: 'bridge', 'mac-address': b['mac-address'], mtu: b['actual-mtu'], disabled: b.disabled, running: b.running, comment: b.comment })),
  ...vlans,
];

const addresses = [
  { '.id': '*1', address: '203.0.113.66/30', network: '203.0.113.64', interface: 'sfp-sfpplus1', 'actual-interface': 'sfp-sfpplus1', disabled: 'false', dynamic: 'false', invalid: 'false', comment: 'Upstream A' },
  { '.id': '*2', address: '198.51.100.66/30', network: '198.51.100.64', interface: 'sfp-sfpplus2', 'actual-interface': 'sfp-sfpplus2', disabled: 'false', dynamic: 'false', invalid: 'false', comment: 'Upstream B' },
  { '.id': '*3', address: '10.20.0.1/24', network: '10.20.0.0', interface: 'ether1', 'actual-interface': 'ether1', disabled: 'false', dynamic: 'false', invalid: 'false', comment: 'OOB management' },
  { '.id': '*4', address: '10.20.10.1/24', network: '10.20.10.0', interface: 'vlan10-servers', 'actual-interface': 'vlan10-servers', disabled: 'false', dynamic: 'false', invalid: 'false' },
  { '.id': '*5', address: '10.20.99.1/24', network: '10.20.99.0', interface: 'vlan99-mgmt', 'actual-interface': 'vlan99-mgmt', disabled: 'false', dynamic: 'false', invalid: 'false' },
];

const connected = addresses.map((a, i) => ({
  '.id': `*${(0x8000_0001 + i).toString(16).toUpperCase()}`,
  'dst-address': `${a.network}/${a.address.split('/')[1]}`,
  gateway: a.interface,
  'pref-src': a.address.split('/')[0],
  distance: '0',
  scope: '10',
  'target-scope': '5',
  'routing-table': 'main',
  active: 'true',
  static: 'false',
  dynamic: 'true',
  disabled: 'false',
}));

const routes = [
  { '.id': '*1', 'dst-address': '0.0.0.0/0', gateway: '203.0.113.65', distance: '1', scope: '30', 'target-scope': '10', 'routing-table': 'main', active: 'true', static: 'true', dynamic: 'false', disabled: 'false', comment: 'Default via upstream A' },
  { '.id': '*2', 'dst-address': '0.0.0.0/0', gateway: '198.51.100.65', distance: '2', scope: '30', 'target-scope': '10', 'routing-table': 'main', active: 'false', static: 'true', dynamic: 'false', disabled: 'false', comment: 'Backup default via upstream B' },
  ...connected,
];

const pools = [
  { '.id': '*1', name: 'pool-servers', ranges: '10.20.10.100-10.20.10.199', comment: 'Server VLAN DHCP' },
];

const dhcpServers = [
  { '.id': '*1', name: 'dhcp-servers', interface: 'vlan10-servers', 'address-pool': 'pool-servers', 'lease-time': '30m', disabled: 'false', invalid: 'false', authoritative: 'yes', 'add-arp': 'false' },
];

const dhcpLeases = [
  { '.id': '*1', address: '10.20.10.101', 'mac-address': mac(0x41), server: 'dhcp-servers', status: 'bound', 'expires-after': '22m14s', 'last-seen': '7m46s', 'active-address': '10.20.10.101', 'active-mac-address': mac(0x41), 'host-name': 'pve-node-01', dynamic: 'true', blocked: 'false', disabled: 'false' },
  { '.id': '*2', address: '10.20.10.102', 'mac-address': mac(0x42), server: 'dhcp-servers', status: 'bound', 'expires-after': '18m02s', 'last-seen': '11m58s', 'active-address': '10.20.10.102', 'active-mac-address': mac(0x42), 'host-name': 'pve-node-02', dynamic: 'true', blocked: 'false', disabled: 'false' },
  { '.id': '*3', address: '10.20.10.20', 'mac-address': mac(0x43), server: 'dhcp-servers', status: 'bound', 'expires-after': '29m40s', 'last-seen': '20s', 'active-address': '10.20.10.20', 'active-mac-address': mac(0x43), 'host-name': 'truenas-01', dynamic: 'false', blocked: 'false', disabled: 'false', comment: 'Storage: reserved' },
];

// The same three filter rules and the NAT rule as the gateway's firewall-rules / nat-rules fixtures.
const filterRules = [
  { '.id': '*1', chain: 'forward', action: 'accept', 'src-address': '10.20.0.0/16', log: 'false', disabled: 'false', dynamic: 'false', invalid: 'false', bytes: '918220114002', packets: '702113877', comment: 'Datacenter egress' },
  { '.id': '*2', chain: 'input', action: 'drop', protocol: 'tcp', 'src-address': '!10.20.99.0/24', 'dst-port': '8728,8291,443', log: 'true', 'log-prefix': 'mgmt-drop', disabled: 'false', dynamic: 'false', invalid: 'false', bytes: '1840220', packets: '30112', comment: 'Management only from the DC jump network' },
  { '.id': '*3', chain: 'forward', action: 'drop', log: 'true', 'log-prefix': 'fwd-drop', disabled: 'false', dynamic: 'false', invalid: 'false', bytes: '22014887', packets: '311402', comment: 'Default drop' },
];

const natRules = [
  { '.id': '*5', chain: 'srcnat', action: 'src-nat', 'src-address': '10.20.0.0/16', 'out-interface': 'sfp-sfpplus1', 'to-addresses': '203.0.113.66', disabled: 'false', dynamic: 'false', invalid: 'false', bytes: '611002877104', packets: '488102331', comment: 'Datacenter outbound NAT' },
];

const systemInfo = {
  identity: { name: 'dc-edge-ccr' },
  resource: {
    uptime: '9w2d05:14:22', version: '7.16.2 (stable)', 'build-time': '2024-11-26 13:48:15', 'factory-software': '7.1',
    'free-memory': '3120000000', 'total-memory': '4294967296', cpu: 'ARM64', 'cpu-count': '4', 'cpu-frequency': '1700',
    'cpu-load': '6', 'free-hdd-space': '112459776', 'total-hdd-space': '134217728', 'architecture-name': 'arm64',
    'board-name': 'CCR2004-1G-12S+2XS', platform: 'MikroTik',
  },
  routerboard: {
    routerboard: 'true', model: 'CCR2004-1G-12S+2XS', 'serial-number': 'DEMO0CCR2004', 'firmware-type': 'al64',
    'factory-firmware': '7.1', 'current-firmware': '7.16.2', 'upgrade-firmware': '7.16.2',
  },
  license: { nlevel: '6' },
  clock: { time: '14:29:41', date: '2026-06-07', 'time-zone-name': 'UTC', 'time-zone-autodetect': 'false', 'dst-active': 'false' },
  health: [
    { '.id': '*D', name: 'cpu-temperature', value: '47', type: 'C' },
    { '.id': '*E', name: 'board-temperature1', value: '38', type: 'C' },
    { '.id': '*F', name: 'fan1-speed', value: '4320', type: 'RPM' },
    { '.id': '*10', name: 'psu1-state', value: 'ok', type: '' },
    { '.id': '*11', name: 'psu2-state', value: 'ok', type: '' },
  ],
  packages: [{ '.id': '*1', name: 'routeros', version: '7.16.2', 'build-time': '2024-11-26 13:48:15', disabled: 'false' }],
};

// A datacenter edge: no hotspot and no PPTP, L2TP only with IPsec, one shaping queue for off-site backups.
const dnsStatic = [
  { '.id': '*1', name: 'dc-edge-ccr.dc.example.com', type: 'A', address: '10.20.99.1', ttl: '1d', disabled: 'false', dynamic: 'false' },
  { '.id': '*2', name: 'pve-node-01.dc.example.com', type: 'A', address: '10.20.10.101', ttl: '1d', disabled: 'false', dynamic: 'false' },
  { '.id': '*3', name: 'pve-node-02.dc.example.com', type: 'A', address: '10.20.10.102', ttl: '1d', disabled: 'false', dynamic: 'false' },
  { '.id': '*4', name: 'truenas-01.dc.example.com', type: 'A', address: '10.20.10.20', ttl: '1d', disabled: 'false', dynamic: 'false' },
  { '.id': '*5', name: 'backup.dc.example.com', type: 'CNAME', cname: 'truenas-01.dc.example.com', ttl: '1d', disabled: 'false', dynamic: 'false', comment: 'Backup target alias' },
  { '.id': '*6', name: 'dc.example.com', type: 'MX', 'mx-preference': '10', 'mx-exchange': 'mail.dc.example.com', ttl: '1d', disabled: 'false', dynamic: 'false' },
  { '.id': '*7', regexp: '.*\\.lab\\.example\\.com', type: 'FWD', 'forward-to': '10.20.10.53', ttl: '1d', disabled: 'false', dynamic: 'false' },
];

const dnsCache = [
  { '.id': '*1', name: 'pve-node-01.dc.example.com', type: 'A', data: '10.20.10.101', ttl: '23h41m', static: 'true' },
  { '.id': '*2', name: 'ntp.example.net', type: 'A', data: '192.0.2.123', ttl: '52m10s', static: 'false' },
  { '.id': '*3', name: 'upgrade.example.org', type: 'A', data: '198.51.100.40', ttl: '4m2s', static: 'false' },
];

const simpleQueues = [
  { '.id': '*1', name: 'offsite-backup', target: '10.20.10.20/32', 'max-limit': '200M/400M', 'limit-at': '0/0', priority: '8/8', queue: 'default-small/default-small', 'packet-marks': '', bytes: '1840221108/9220114877101', packets: '2210441/6610044', disabled: 'false', dynamic: 'false', invalid: 'false', comment: 'Cap nightly replication' },
];

const backupFiles = [
  { '.id': '*1', name: 'dc-edge-ccr-2026-06-01.backup', type: 'backup', size: '412 KiB', 'creation-time': '2026-06-01 02:00:04' },
  { '.id': '*2', name: 'dc-edge-ccr-2026-06-07.backup', type: 'backup', size: '418 KiB', 'creation-time': '2026-06-07 02:00:03' },
  { '.id': '*3', name: 'dc-edge-ccr-2026-06-07.rsc', type: 'script', size: '21 KiB', 'creation-time': '2026-06-07 02:00:05' },
];

const coreSwitches = [
  { name: 'dc-core-sw-a', port: 'sfp28-1', address: '10.20.99.2', macByte: 0x50, remotePort: 'Ethernet1/49' },
  { name: 'dc-core-sw-b', port: 'sfp28-2', address: '10.20.99.3', macByte: 0x51, remotePort: 'Ethernet1/49' },
];

const neighbors = coreSwitches.map((sw, i) => ({
  '.id': `*${i + 1}`,
  interface: `${sw.port},bridge-dc`,
  address: sw.address,
  address4: sw.address,
  'mac-address': mac(sw.macByte),
  identity: sw.name,
  platform: 'Example NOS',
  version: '4.2.1',
  'system-caps': 'bridge,router',
  'system-caps-enabled': 'bridge,router',
  'system-description': 'Example NOS 4.2.1 datacenter switch',
  'interface-name': sw.remotePort,
  'discovered-by': 'lldp',
  age: `${18 + i}s`,
  uptime: '41d3h12m',
}));

const lldpInterfaces = coreSwitches.map((sw, i) => ({
  '.id': `*${i + 1}`,
  name: sw.port,
  interface: sw.port,
  'mac-address': mac(sw.macByte),
  'chassis-id': mac(sw.macByte),
  'port-id': sw.remotePort,
  'system-name': sw.name,
}));

const topology = {
  nodes: [
    // MikroTikTopologyNode as the API returns it (2b0b89c8d): the router is "router" with platform, board, version and
    // address null; a neighbour keeps what discovery reported.
    { id: 'self', label: 'dc-edge-ccr', type: 'router', vendor: 'mikrotik', interface_count: 12, platform: null, board: null, version: null, address: null },
    ...coreSwitches.map((sw) => ({ id: `neighbor:${mac(sw.macByte)}`, label: sw.name, type: 'neighbor', vendor: null, platform: 'Example NOS', board: null, version: '4.2.1', address: sw.address })),
  ],
  edges: coreSwitches.map((sw) => ({ id: `local:dc-edge-ccr|${sw.port}|${mac(sw.macByte)}|lldp`, source: 'self', target: `neighbor:${mac(sw.macByte)}`, interface: sw.port, protocol: 'lldp' })),
  warnings: [] as string[],
};

const snmpV3Users = [
  { '.id': '*1', name: 'freesdn-monitor', 'auth-protocol': 'SHA1', 'encryption-protocol': 'AES', addresses: '10.20.99.0/24', comment: 'FreeSDN polling' },
];

/** Reads whose backend answer is not the {items} list wrapper. */
const bare: Record<string, unknown> = {
  'system/firmware/status': { channel: 'stable', 'installed-version': '7.16.2', 'latest-version': '7.17', status: 'New version is available', 'last-checked': 'dec/07/2026 06:00:12' },
  'system/packages': systemInfo.packages,
  'system/backup/list': backupFiles,
  'system/neighbors': neighbors,
  'system/neighbors/settings': { protocol: 'cdp,lldp,mndp', 'discover-interface-list': 'LAN' },
  'system/lldp': lldpInterfaces,
  'security/snmp/trap-targets': [{ host: '10.20.99.20' }],
  'security/snmp/v3-users': snmpV3Users,
};

const singletons: Record<string, unknown> = {
  'security/snmp/settings': { enabled: 'true', contact: 'noc@example.com', location: 'DC rack 4', 'trap-community': '***', 'trap-version': '2', 'trap-generators': 'temp-exception', 'engine-id': '', 'src-address': '::', vrf: 'main' },
  'vpn/l2tp/server': { enabled: 'true', 'max-mtu': '1450', 'max-mru': '1450', mrru: 'disabled', authentication: 'mschap2', 'keepalive-timeout': '30', 'default-profile': 'default-encryption', 'use-ipsec': 'required', caller: '', 'one-session-per-host': 'true' },
  'vpn/pptp/server': { enabled: 'false', 'max-mtu': '1450', 'max-mru': '1450', mrru: 'disabled', authentication: 'mschap2', 'keepalive-timeout': '30', 'default-profile': 'default-encryption' },
};

const lists: Record<string, unknown[]> = {
  'interfaces/list': interfaceList,
  'interfaces/ethernet': ethernet,
  'interfaces/bridges': bridges,
  'ip/addresses': addresses,
  'ip/pools': pools,
  'routing/routes': routes,
  'dhcp/servers': dhcpServers,
  'dhcp/leases': dhcpLeases,
  'firewall/filter': filterRules,
  'firewall/nat': natRules,
  'dns/static': dnsStatic,
  'dns/cache': dnsCache,
  'hotspot/servers': [],
  'hotspot/user-profiles': [],
  'hotspot/active': [],
  'queues/simple': simpleQueues,
  'queues/tree': [],
};

/** The demo MikroTik's answer to ``/gateway-mikrotik-<domain>/{id}/<tail>``, or undefined (the caller's default). */
export function mikrotikRead(controllerId: string, domainAndTail: string): unknown {
  if (controllerId !== firewallDemoIds.gwMikrotik) return undefined;
  if (domainAndTail === 'system/info') return { controller_id: controllerId, ...systemInfo, fetched_at: FETCHED_AT };
  // MikroTikTopologyResponse has nodes, edges and warnings only.
  if (domainAndTail === 'system/topology') return topology;
  if (domainAndTail in bare) return bare[domainAndTail];
  if (domainAndTail in singletons) return { controller_id: controllerId, item: singletons[domainAndTail], fetched_at: FETCHED_AT };
  const items = lists[domainAndTail];
  if (!items) return undefined;
  return { controller_id: controllerId, items, fetched_at: FETCHED_AT, limit: 200, offset: 0, total: items.length };
}
