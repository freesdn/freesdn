// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Firewall orchestration (gateway module) for the demo: canonical VLANs, VLAN
 * templates, distribution records, drift events and the imported gateway cache.
 *
 * Everything is derived from the fixtures the rest of the demo already shows
 * (networkVlans, firewallRules, firewallNatRules, firewallVpnTunnels), so the
 * orchestration tabs and the plain Firewall pages describe the same network.
 * Value sets follow the backend: app/modules/gateway/models.py enums and the
 * defaults sync_service.py writes into the imported_* tables.
 */
import type { ApiSchemas as S } from '@/lib/api/generated';
import { demoCameraId, demoIds } from './identity';
import { firewallDemoIds, firewallNatRules, firewallRules, firewallVpnTunnels, networkVlans } from './fixtures';

const iso = (minutesAgo = 0) => new Date(Date.now() - minutesAgo * 60_000).toISOString();
const org = demoIds.org;
const id = (prefix: string, n: number) => demoCameraId(`${prefix}-${n}`);

/** The gateway each site's VLANs were adopted from (the site's "brain"), by its own id as the server stores it. */
const BRAIN: Record<string, string> = {
  [demoIds.hq]: firewallDemoIds.gwOpnsense,
  [demoIds.branch]: firewallDemoIds.gwPfsense,
  [demoIds.dc]: firewallDemoIds.gwMikrotik,
};

// ── VLAN templates ──────────────────────────────────────────────────────────
// models.py VLANPurpose: general, management, guest, iot, voip, cameras, servers, dmz
const PURPOSE: Record<string, string> = {
  data: 'general', guest: 'guest', voice: 'voip', camera: 'cameras', iot: 'iot', management: 'management',
};

const tpl = (n: number, name: string, vlan_id: number, purpose: string, subnet: string, gw: string, description: string, dhcp = true): S['VLANTemplateResponse'] => ({
  id: id('c7000000', n),
  organization_id: org,
  name,
  description,
  vlan_id,
  purpose,
  subnet_template: subnet,
  gateway_ip_template: gw,
  dhcp_enabled: dhcp,
  dhcp_options: dhcp ? { lease_time: 86_400, dns_servers: ['10.10.0.53'] } : {},
  settings: {},
  created_at: iso(60 * 24 * 60),
  updated_at: iso(60 * 24 * (20 - n)),
});

export const vlanTemplates: S['VLANTemplateResponse'][] = [
  tpl(1, 'Standard corporate', 10, 'general', '10.10.10.0/24', '10.10.10.1', 'Staff workstations; every site gets the subnet as it is here.'),
  tpl(2, 'Guest internet only', 20, 'guest', '10.10.20.0/24', '10.10.20.1', 'Client isolation on, no route to internal VLANs.'),
  tpl(3, 'Voice', 30, 'voip', '10.10.30.0/24', '10.10.30.1', 'SIP handsets with LLDP-MED.'),
  tpl(4, 'Cameras', 40, 'cameras', '10.10.40.0/24', '10.10.40.1', 'Surveillance; NVR is the only allowed peer.'),
  tpl(5, 'Management', 99, 'management', '10.10.99.0/24', '10.10.99.1', 'Infrastructure management plane, static addressing.', false),
];
const templateFor = (vlanId: number) => vlanTemplates.find((t) => t.vlan_id === vlanId)?.id ?? null;

// ── Canonical VLANs (one per networkVlans row) ──────────────────────────────
export const canonicalVlans: S['CanonicalVLANResponse'][] = networkVlans.map((v, i) => {
  const hq = v.site_id === demoIds.hq;
  return {
    id: id('c7100000', i + 1),
    organization_id: org,
    site_id: v.site_id,
    vlan_id: v.vlan_id,
    name: v.name,
    description: v.description,
    purpose: PURPOSE[v.purpose] ?? 'general',
    subnet: v.cidr,
    gateway_ip: v.gateway,
    dhcp_enabled: v.dhcp_enabled,
    dhcp_range_start: v.dhcp_enabled ? (v.dhcp_start ?? null) : null,
    dhcp_range_end: v.dhcp_enabled ? (v.dhcp_end ?? null) : null,
    dhcp_lease_time: 86_400,
    dhcp_dns_servers: v.dhcp_enabled ? [v.gateway] : [],
    dhcp_domain: v.dhcp_enabled ? (hq ? 'hq.example.test' : 'branch.example.test') : null,
    // models.py ManagementState: HQ is managed by FreeSDN; the branch was
    // adopted from its router, and its camera VLAN is only watched.
    management_state: hq ? 'managed' : v.vlan_id === 40 ? 'monitored' : 'adopted',
    source_device_id: BRAIN[v.site_id] ?? null,
    external_ids: (hq ? { opnsense: `vlan0.${v.vlan_id}` } : { mikrotik: `vlan${v.vlan_id}` }) as Record<string, string>,
    template_id: hq ? templateFor(v.vlan_id) : null,
    created_at: iso(60 * 24 * (hq ? 45 : 30)),
    updated_at: iso(60 * 24 * (3 + (i % 9))),
  };
});
const vlanRow = (site: string, vlanId: number) =>
  canonicalVlans.find((v) => v.site_id === site && v.vlan_id === vlanId);

// ── Distribution records ────────────────────────────────────────────────────
const dist = (
  n: number, site: string, vlanId: number, action: string, status: string, startedMin: number | null,
  durationSec: number | null, error: string | null = null,
): S['DistributionResponse'] => ({
  id: id('c7200000', n),
  organization_id: org,
  site_id: site,
  resource_type: 'vlan',
  resource_id: vlanRow(site, vlanId)?.id ?? id('c7100000', 0),
  action,
  status,
  started_at: startedMin === null ? null : iso(startedMin),
  completed_at: startedMin === null || durationSec === null ? null : iso(startedMin - durationSec / 60),
  error_message: error,
  rollback_executed: status === 'rolled_back',
  created_at: iso((startedMin ?? 0) + 1),
});

export const distributions: S['DistributionResponse'][] = [
  dist(1, demoIds.hq, 50, 'update', 'completed', 95, 42),
  dist(2, demoIds.hq, 30, 'update', 'completed', 60 * 26, 38),
  dist(3, demoIds.hq, 40, 'create', 'completed', 60 * 24 * 6, 51),
  dist(4, demoIds.branch, 20, 'update', 'failed', 60 * 5, 19,
    'BR-LTE-GW-01 accepted the change but BR-EDGE-RTR-01 timed out after 15 s; nothing was applied there.'),
  // A VLAN create rolled back (27.01): only a create can be, and its removal is a record of its own (7).
  dist(5, demoIds.branch, 30, 'create', 'rolled_back', 60 * 24 * 3, 64),
  dist(6, demoIds.hq, 99, 'update', 'pending', null, null),
  dist(7, demoIds.branch, 30, 'delete', 'completed', 60 * 24 * 2, 22),
];

/**
 * The detail route's extra fields (DistributionDetailResponse) for the records the demo opens: which steps made
 * what, which found it already there, and what the rollback kept and why (28fde7cc1).
 */
type Step = S['DistributionStepResult'];
const detail: Record<string, { plan: Record<string, unknown>; step_results: Step[] }> = {
  [id('c7200000', 3)]: {
    plan: {},
    step_results: [
      { tier: 0, device_id: firewallDemoIds.gwOpnsense, action: 'verify_reachable', status: 'success', duration_ms: 410 },
      { tier: 1, device_id: firewallDemoIds.gwOpnsense, action: 'create_vlan_interface', status: 'success', created: true, duration_ms: 2140 },
      { tier: 1, device_id: firewallDemoIds.gwOpnsense, action: 'create_dhcp_scope', status: 'success', created: true, duration_ms: 1830 },
      { tier: 3, device_id: 'dev-sw-core', action: 'create_vlan', status: 'success', already_existed: true, duration_ms: 960 },
      { tier: 5, action: 'verify_all', status: 'success', duration_ms: 3020 },
    ],
  },
  [id('c7200000', 5)]: {
    plan: {},
    step_results: [
      { tier: 1, device_id: firewallDemoIds.gwPfsense, action: 'create_vlan_interface', status: 'success', created: true, duration_ms: 1710 },
      { tier: 1, device_id: firewallDemoIds.gwPfsense, action: 'create_dhcp_scope', status: 'success', created: true, duration_ms: 1290 },
      { tier: 3, device_id: 'dev-gw-br-lte', action: 'create_vlan', status: 'success', already_existed: true, duration_ms: 880 },
      { tier: 5, action: 'verify_all', status: 'success', duration_ms: 2450 },
    ],
  },
  [id('c7200000', 7)]: {
    plan: { rolls_back: id('c7200000', 5) },
    step_results: [
      // As the lab removal answered (2026-12-07): removed steps in order, then verify_all, then the kept rows
      // under the original create step's name and tier, with the reason.
      { tier: 0, device_id: firewallDemoIds.gwPfsense, action: 'verify_reachable', status: 'success', duration_ms: 380 },
      { tier: 1, device_id: firewallDemoIds.gwPfsense, action: 'delete_dhcp_scope', status: 'success', undoes: 'create_dhcp_scope', duration_ms: 1240 },
      { tier: 2, device_id: firewallDemoIds.gwPfsense, action: 'delete_vlan_interface', status: 'success', undoes: 'create_vlan_interface', duration_ms: 1520 },
      { tier: 5, action: 'verify_all', status: 'success', duration_ms: 2210 },
      { tier: 3, device_id: 'dev-gw-br-lte', action: 'create_vlan', status: 'kept', reason: 'it was there before this distribution' },
    ],
  },
};

// ── Drift events ────────────────────────────────────────────────────────────
// Only what drift_service.py makes, in its words: a VLAN that is missing or switched off, a DHCP scope that is
// missing or left on. A range, an address or a description that differs is no event: nothing compares them.
type Drift = Pick<S['DriftEventResponse'], 'drift_type' | 'severity' | 'resource_type' | 'message' | 'expected_value' | 'actual_value'>;
const vlanDrift = (v: S['CanonicalVLANResponse'], role: string, off = false): Drift => ({
  drift_type: off ? 'resource_modified' : 'resource_missing',
  severity: 'critical',
  resource_type: 'vlan',
  message: off
    ? `VLAN ${v.vlan_id} (${v.name}) is switched off on the ${role} device: switch it on there`
    : `VLAN ${v.vlan_id} (${v.name}) missing on ${role} device`,
  expected_value: { vlan_id: v.vlan_id, name: v.name, subnet: v.subnet },
  actual_value: off ? { vlan_id: v.vlan_id, disabled: true } : null,
});
const dhcpDrift = (v: S['CanonicalVLANResponse'], leftOn?: { range_start: string; range_end: string }): Drift => ({
  drift_type: leftOn ? 'resource_added' : 'resource_missing',
  severity: 'warning',
  resource_type: 'dhcp_scope',
  message: leftOn
    ? `DHCP is off for VLAN ${v.vlan_id} (${v.name}), and the brain device still hands out addresses on vlan${v.vlan_id}: switch it off there`
    : `DHCP scope for vlan${v.vlan_id} (${v.dhcp_range_start}-${v.dhcp_range_end}) missing on brain device`,
  expected_value: leftOn
    ? { interface: `vlan${v.vlan_id}`, dhcp_enabled: false }
    : { interface: `vlan${v.vlan_id}`, range_start: v.dhcp_range_start, range_end: v.dhcp_range_end },
  actual_value: leftOn ? { interface: `vlan${v.vlan_id}`, ...leftOn } : null,
});
const drift = (
  n: number, site: string, vlanId: number, device: string, make: (v: S['CanonicalVLANResponse']) => Drift,
  ageMin: number, resolution = 'pending',
): S['DriftEventResponse'] => {
  const vlan = vlanRow(site, vlanId)!;
  return {
    id: id('c7300000', n),
    organization_id: org,
    site_id: site,
    device_id: device,
    // A VLAN without a scope of its own is checked by its own range, under its own id.
    resource_id: vlan.id,
    ...make(vlan),
    resolution,
    resolved_at: resolution === 'pending' ? null : iso(ageMin - 30),
    // A later check that finds it in order again names nobody.
    resolved_by: resolution === 'pending' || resolution === 'auto_fixed' ? null : 'demo-admin',
    created_at: iso(ageMin),
  };
};

export const driftEvents: S['DriftEventResponse'][] = [
  drift(1, demoIds.branch, 20, BRAIN[demoIds.branch], (v) => dhcpDrift(v), 60 * 4),
  drift(2, demoIds.hq, 50, 'dev-gw-hq-annex', (v) => vlanDrift(v, 'limb'), 60 * 2),
  drift(3, demoIds.branch, 30, 'dev-gw-br-lte', (v) => vlanDrift(v, 'limb', true), 60 * 30),
  drift(4, demoIds.hq, 30, 'dev-gw-hq-annex', (v) => vlanDrift(v, 'limb'), 60 * 24 * 2, 'auto_fixed'),
  drift(5, demoIds.branch, 99, BRAIN[demoIds.branch],
    (v) => dhcpDrift(v, { range_start: '10.30.0.100', range_end: '10.30.0.150' }), 60 * 24 * 5, 'accepted'),
];

/** drift_service.get_summary: totals by severity plus pending / resolved. */
export const driftSummary = (q: Record<string, unknown>) => {
  const rows = driftEvents.filter((e) => !q.site_id || e.site_id === q.site_id);
  const pending = rows.filter((e) => e.resolution === 'pending').length;
  return {
    total: rows.length,
    critical: rows.filter((e) => e.severity === 'critical').length,
    warning: rows.filter((e) => e.severity === 'warning').length,
    info: rows.filter((e) => e.severity === 'info').length,
    pending,
    resolved: rows.length - pending,
  };
};

/** dashboard_api.dashboard_overview. */
export const orchestrationOverview = (q: Record<string, unknown>) => {
  const bySite = <T extends { site_id: string }>(rows: T[]) => rows.filter((r) => !q.site_id || r.site_id === q.site_id);
  return {
    total_vlans: bySite(canonicalVlans).length,
    total_role_maps: q.site_id ? (BRAIN[String(q.site_id)] ? 1 : 0) : 2,
    total_distributions: bySite(distributions).length,
    open_drift_events: bySite(driftEvents).filter((e) => e.resolution === 'pending').length,
  };
};

// ── Imported gateway cache (sync_service.py) ────────────────────────────────
// Each row is kept beside its site for the ?site_id= filter the endpoints apply.
type Sited<T> = { site: string; row: T };
const synced = iso(7);

const ACTION: Record<string, string> = { allow: 'pass', deny: 'block', reject: 'reject' };
const importedRules: Sited<S['ImportedRuleResponse']>[] = firewallRules.map((r, i) => ({
  site: r.site_id,
  row: {
    id: id('c7400000', i + 1),
    site_id: r.site_id,
    device_id: BRAIN[r.site_id],
    external_id: `rule-${String(i + 1).padStart(4, '0')}`,
    rule_index: r.rule_order,
    name: r.name,
    description: r.description ?? null,
    direction: 'in',
    action: ACTION[r.action] ?? 'block',
    protocol: r.protocol,
    source: { address: r.source_address, port: r.source_port },
    destination: { address: r.dest_address, port: r.dest_port },
    is_enabled: r.is_enabled,
    hit_count: r.hit_count,
    last_hit: r.hit_count > 0 ? iso(1 + (i % 50)) : null,
    last_synced_at: synced,
  },
}));

const importedNat: Sited<S['ImportedNATResponse']>[] = firewallNatRules.map((r, i) => ({
  site: r.site_id,
  row: {
    id: id('c7500000', i + 1),
    site_id: r.site_id,
    device_id: BRAIN[r.site_id],
    external_id: `nat-${String(i + 1).padStart(4, '0')}`,
    name: r.name,
    description: r.description ?? null,
    // sync_service writes the vendor's type, defaulting to dnat; masquerade is source NAT.
    nat_type: r.nat_type === 'dnat' ? 'dnat' : 'snat',
    source: { address: r.original_address, port: r.original_port },
    destination: { interface: r.interface },
    translation: { address: r.translated_address, port: r.translated_port },
    is_enabled: r.is_enabled,
    last_synced_at: synced,
  },
}));

const importedVpn: Sited<S['ImportedVPNResponse']>[] = firewallVpnTunnels.map((t, i) => ({
  site: t.site_id,
  row: {
    id: id('c7600000', i + 1),
    site_id: t.site_id,
    device_id: BRAIN[t.site_id],
    external_id: `${t.vpn_type}-${i + 1}`,
    name: t.name,
    description: t.description ?? null,
    vpn_type: t.vpn_type,
    status: t.status === 'up' ? 'up' : 'down',
    local_config: { address: t.local_address, subnets: t.local_subnets },
    remote_config: { address: t.remote_address, subnets: t.remote_subnets },
    stats: { bytes_in: t.bytes_in, bytes_out: t.bytes_out },
    last_synced_at: synced,
  },
}));

const iface = (
  n: number, site: string, name: string, if_type: string, ipv4: string | null, subnet: string | null,
  vlan: number | null, up: boolean, description: string, parent: string | null = null,
): Sited<S['ImportedInterfaceResponse']> => ({
  site,
  row: {
    id: id('c7700000', n),
    site_id: site,
    device_id: site === demoIds.hq ? firewallDemoIds.gwOpnsense : firewallDemoIds.gwMikrotik,
    external_id: name,
    name,
    description,
    if_type,
    ipv4_address: ipv4,
    ipv4_subnet: subnet,
    ipv6_address: null,
    mac_address: `02:00:00:7a:00:${n.toString(16).padStart(2, '0')}`,
    mtu: if_type === 'wireguard' ? 1420 : 1500,
    is_enabled: true,
    is_up: up,
    status: up ? 'up' : 'down',
    parent_interface: parent,
    vlan_tag: vlan,
    stats: up ? { rx_bytes: 9_000_000_000 * (n % 7 + 1), tx_bytes: 6_000_000_000 * (n % 5 + 1) } : {},
    last_synced_at: synced,
  },
});

const importedIfaces: Sited<S['ImportedInterfaceResponse']>[] = [
  iface(1, demoIds.hq, 'igc0', 'ethernet', '203.0.113.10', '203.0.113.0/28', null, true, 'WAN (primary ISP)'),
  iface(2, demoIds.hq, 'igc1', 'ethernet', '10.10.0.1', '10.10.0.0/24', null, true, 'LAN trunk'),
  iface(3, demoIds.hq, 'igc2', 'ethernet', '198.51.100.34', '198.51.100.32/29', null, true, 'WAN2 (backup ISP)'),
  iface(4, demoIds.hq, 'igc3', 'ethernet', null, null, null, false, 'Spare, no link'),
  ...networkVlans
    .filter((v) => v.site_id === demoIds.hq)
    .map((v, i) => iface(10 + i, demoIds.hq, `vlan0.${v.vlan_id}`, 'vlan', v.gateway, v.cidr, v.vlan_id, true, v.name, 'igc1')),
  iface(20, demoIds.hq, 'wg0', 'wireguard', '10.255.0.1', '10.255.0.0/24', null, true, 'WireGuard to the datacenter'),
  iface(30, demoIds.dc, 'ix0', 'ethernet', '203.0.113.66', '203.0.113.64/28', null, true, 'WAN'),
  iface(31, demoIds.dc, 'ix1', 'ethernet', '10.50.0.1', '10.50.0.0/24', null, true, 'Server LAN'),
];

const LEASE_HOSTS = ['ws-0142', 'ws-0143', 'lt-0087', 'lt-0091', 'printer-l2', 'conf-a-display', 'ws-0150', 'lt-0102'];
const importedLeases: S['ImportedDHCPLeaseResponse'][] = [
  ...LEASE_HOSTS.map((h, i) => ({ h, i, site: demoIds.hq, net: '10.10.10', vif: 'vlan0.10' })),
  ...['guest-phone', 'guest-laptop', 'guest-tablet'].map((h, i) => ({ h, i: i + 20, site: demoIds.hq, net: '10.10.20', vif: 'vlan0.20' })),
].map(({ h, i, site, net, vif }) => ({
  id: id('c7800000', i + 1),
  organization_id: org,
  site_id: site,
  device_id: firewallDemoIds.gwOpnsense,
  hostname: h.startsWith('guest') ? null : `${h}.hq.example.test`,
  ip_address: `${net}.${60 + i}`,
  mac_address: `02:00:00:7b:${net.endsWith('20') ? '20' : '10'}:${(i + 1).toString(16).padStart(2, '0')}`,
  interface: vif,
  status: i === 5 ? 'expired' : 'active',
  last_synced_at: synced,
}));

/** {items,total,limit,offset} with the endpoints' site filter and paging. */
function page<T>(rows: T[], q: Record<string, unknown>) {
  const limit = Number(q.limit ?? 100);
  const offset = Number(q.offset ?? 0);
  return { items: rows.slice(offset, offset + limit), total: rows.length, limit, offset };
}
const sited = <T>(rows: Sited<T>[], q: Record<string, unknown>) =>
  page(rows.filter((r) => !q.site_id || r.site === q.site_id).map((r) => r.row), q);

export const orchestrationRoutes = (path: string, q: Record<string, unknown>): unknown => {
  const bySite = <T extends { site_id: string | null }>(rows: T[]) => rows.filter((r) => !q.site_id || r.site_id === q.site_id);
  switch (path) {
    case '/firewall/dashboard/overview': return orchestrationOverview(q);
    case '/firewall/drift/summary': return driftSummary(q);
    case '/firewall/drift/events': {
      const rows = bySite(driftEvents)
        .filter((e) => !q.severity || e.severity === q.severity)
        .filter((e) => q.resolved == null || (e.resolution !== 'pending') === (String(q.resolved) === 'true'));
      return page(rows, q);
    }
    case '/firewall/vlans': return page(bySite(canonicalVlans), q);
    case '/firewall/distribution': return page(bySite(distributions), q);
    case '/firewall/templates': return page(vlanTemplates, q);
    case '/firewall/dashboard/firewall-rules': return sited(importedRules, q);
    case '/firewall/dashboard/nat-rules': return sited(importedNat, q);
    case '/firewall/dashboard/vpn-tunnels': return sited(importedVpn, q);
    case '/firewall/dashboard/interfaces': return sited(importedIfaces, q);
    case '/firewall/dashboard/dhcp-leases': return page(bySite(importedLeases), q);
  }
  const oneVlan = path.match(/^\/firewall\/vlans\/([^/]+)$/);
  if (oneVlan) return canonicalVlans.find((v) => v.id === oneVlan[1]) ?? null;
  const oneDist = path.match(/^\/firewall\/distribution\/([^/]+)$/);
  if (oneDist) {
    const row = distributions.find((d) => d.id === oneDist[1]);
    if (!row) return null;
    const extra = detail[row.id] ?? { plan: {}, step_results: [] };
    return {
      ...row, ...extra, rollback_plan: null, rollback_executed: row.status === 'rolled_back',
      error_device_id: null, error_tier: null,
    } satisfies S['DistributionDetailResponse'];
  }
  const oneTpl = path.match(/^\/firewall\/templates\/([^/]+)$/);
  if (oneTpl) return vlanTemplates.find((t) => t.id === oneTpl[1]) ?? null;
  return undefined;
};
