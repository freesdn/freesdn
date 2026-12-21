// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Edit forms opened on a gateway row as the gateway has it. The NAT and routing tabs list OPNsense's and pfSense's
 * rows under their own field names (the backend adds `source` / `destination` beside OPNsense's `source_net` /
 * `destination_net`); these read them into the write request's fields, and the edit sends only what changed.
 */
import type { OpenVPNInstanceRequest, ShaperPipeRequest, ShaperQueueRequest, ShaperRuleRequest, SourceNATRuleRequest, StaticRouteRequest, WireGuardPeerRequest, WireGuardServerRequest } from '@/lib/api/types';
import { splitEndpoint } from '../gatewayWriteFields';
import { flagOn } from '@/lib/vendorFlag';

const text = (...values: unknown[]): string => {
  for (const v of values) if (typeof v === 'string' && v.trim() && v.trim().toLowerCase() !== 'any') return v.trim();
  return '';
};

/**
 * The id a write names a row by: OPNsense's `uuid`, else `id`. pfSense's REST API numbers its rows from 0, so a
 * plain `uuid || id` lost the first row (no Edit or Delete on it).
 */
export function rowWriteId(row: Record<string, unknown>): string | null {
  for (const v of [row.uuid, row.id]) {
    if (typeof v === 'number' && Number.isFinite(v)) return String(v);
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  return null;
}

/**
 * Whether a static route is on. OPNsense before 26.7 and pfSense send `disabled`; OPNsense 26.7 renamed it to
 * `enabled` (opnsense/core Routes/Route.xml). A row with neither is on, as both vendors default.
 */
export function routeEnabled(row: Record<string, unknown>): boolean {
  if (row.enabled !== undefined && row.enabled !== null && row.enabled !== '') return flagOn(row.enabled, true);
  return !flagOn(row.disabled, false);
}

export type SourceNatForm = Required<Pick<SourceNATRuleRequest, 'interface' | 'enabled'>> & {
  source_net: string;
  destination_net: string;
  target: string;
  description: string;
};

/**
 * A source NAT row. OpenWrt's is a fw4 redirect in UCI names: its zone `dest`, its match `src_ip` and `dest_ip`, the
 * address it rewrites to `src_dip`, and `target` its type (SNAT), never an address. Its ports are not in this form,
 * so an edit leaves them as they are.
 */
export function sourceNatFormFromRow(row: Record<string, unknown>): SourceNatForm {
  const target = text(row.target);
  return {
    interface: text(row.interface, row.dest) || 'wan',
    source_net: text(row.source_net, row.source, row.src_ip),
    destination_net: text(row.destination_net, row.destination, row.dest_ip),
    target: text(row.src_dip) || (target.toUpperCase() === 'SNAT' ? '' : target),
    description: text(row.description, row.descr, row.name),
    enabled: flagOn(row.enabled, true),
  };
}

/** `interface` is OpenWrt's logical network (lan, wan); only the OpenWrt page shows and sends it. */
export type StaticRouteForm = { network: string; gateway: string; description: string; enabled: boolean; interface?: string };

/** The prefix length of a dotted IPv4 netmask, or null when it is not one. */
export function maskPrefix(mask: string): number | null {
  const parts = mask.split('.');
  if (parts.length !== 4) return null;
  let bits = '';
  for (const p of parts) {
    const n = Number(p);
    if (!/^\d{1,3}$/.test(p) || n > 255) return null;
    bits += n.toString(2).padStart(8, '0');
  }
  if (!/^1*0*$/.test(bits)) return null;
  const zero = bits.indexOf('0');
  return zero === -1 ? 32 : zero;
}

/**
 * An OpenWrt (netifd) route's network: `target` as CIDR, or `target` with its separate `netmask` (as LuCI writes
 * it). With neither a prefix nor a netmask, netifd takes the target as one host.
 */
export function openWrtRouteNetwork(row: Record<string, unknown>): string {
  const target = text(row.network, row.target);
  if (!target || target.includes('/')) return target;
  const mask = text(row.netmask);
  const prefix = mask ? maskPrefix(mask) : null;
  if (prefix !== null) return `${target}/${prefix}`;
  if (mask) return `${target} / ${mask}`;
  return `${target}/${target.includes(':') ? 128 : 32}`;
}

export function staticRouteFormFromRow(row: Record<string, unknown>): StaticRouteForm {
  return {
    network: text(row.network) || openWrtRouteNetwork(row),
    gateway: text(row.gateway),
    description: text(row.description, row.descr),
    enabled: routeEnabled(row),
    interface: text(row.interface) || undefined,
  };
}

/** The fields whose value differs from the row's; an emptied source or destination is sent as "any". */
export function sourceNatChanges(before: SourceNatForm, after: SourceNatForm): Partial<SourceNATRuleRequest> {
  const out: Partial<SourceNATRuleRequest> = {};
  (Object.keys(after) as Array<keyof SourceNatForm>).forEach((k) => {
    const v = after[k];
    if (v === before[k]) return;
    if ((k === 'source_net' || k === 'destination_net') && v === '') (out as Record<string, unknown>)[k] = 'any';
    else (out as Record<string, unknown>)[k] = typeof v === 'string' ? v.trim() : v;
  });
  return out;
}

/**
 * A route edit: the backend's request always carries network and gateway (both required), plus whatever else
 * changed. `null` when nothing did.
 */
export function staticRouteChanges(before: StaticRouteForm, after: StaticRouteForm): StaticRouteRequest | null {
  const body: StaticRouteRequest = { network: after.network.trim(), gateway: after.gateway.trim() };
  let changed = body.network !== before.network || body.gateway !== before.gateway;
  if (after.description.trim() !== before.description) { body.description = after.description.trim(); changed = true; }
  if (after.enabled !== before.enabled) { body.enabled = after.enabled; changed = true; }
  if (after.interface && after.interface !== before.interface) { body.interface = after.interface; changed = true; }
  return changed ? body : null;
}

const list = (v: unknown): string => (Array.isArray(v) ? v.filter((x) => typeof x === 'string' && x.trim()).join(', ') : text(v));
const num = (v: unknown): number | null => {
  const n = typeof v === 'number' ? v : typeof v === 'string' && v.trim() ? Number(v) : NaN;
  return Number.isFinite(n) && n > 0 ? n : null;
};

export type WireGuardServerForm = { name: string; listen_port: number; tunnel: string; enabled: boolean };

/** An OPNsense or pfSense WireGuard server row (pfSense's tunnel: `name` from its description, `tunnel_address` a list). */
export function wireGuardServerFormFromRow(row: Record<string, unknown>): WireGuardServerForm {
  return {
    name: text(row.name, row.description, row.descr),
    listen_port: num(row.listen_port ?? row.port) ?? 51820,
    tunnel: list(row.tunnel_address ?? row.tunneladdress),
    enabled: flagOn(row.enabled, true),
  };
}

/** A server edit: `name` always (the API requires it), the rest only when changed; null when nothing did. */
export function wireGuardServerChanges(before: WireGuardServerForm, after: WireGuardServerForm): WireGuardServerRequest | null {
  const body: WireGuardServerRequest = { name: after.name.trim() };
  let changed = body.name !== before.name;
  if (after.listen_port !== before.listen_port) { body.listen_port = after.listen_port; changed = true; }
  if (after.tunnel.trim() !== before.tunnel) { body.tunnel_address = after.tunnel.trim(); changed = true; }
  if (after.enabled !== before.enabled) { body.enabled = after.enabled; changed = true; }
  return changed ? body : null;
}

export type WireGuardPeerForm = {
  server: string; name: string; public_key: string; allowed: string; endpoint: string; keepalive: number | null; enabled: boolean;
};

/**
 * A peer row. Its server: pfSense names the tunnel (`tunnel`); OPNsense lists the peer under its server's `peers`.
 * Its endpoint: pfSense sends `endpoint_address` / `endpoint_port`, OPNsense `server_address` / `server_port`.
 */
export function wireGuardPeerFormFromRow(row: Record<string, unknown>, servers: unknown): WireGuardPeerForm {
  const id = rowWriteId(row);
  const owner = Array.isArray(servers)
    ? (servers as Record<string, unknown>[]).find((s) => Array.isArray(s?.peers) && id !== null && (s.peers as unknown[]).includes(id))
    : undefined;
  const host = text(row.endpoint_address, row.server_address);
  const port = num(row.endpoint_port ?? row.server_port);
  return {
    server: text(row.server, row.tunnel) || (owner ? rowWriteId(owner) ?? '' : ''),
    name: text(row.name, row.description, row.descr),
    public_key: text(row.public_key, row.pubkey),
    allowed: list(row.tunnel_address ?? row.allowed_ips ?? row.allowedips),
    endpoint: host ? (port ? `${host.includes(':') ? `[${host}]` : host}:${port}` : host) : '',
    keepalive: num(row.keepalive),
    enabled: flagOn(row.enabled, true),
  };
}

/** A peer edit: `name` always, the rest only when changed; null when nothing did. */
export function wireGuardPeerChanges(before: WireGuardPeerForm, after: WireGuardPeerForm): WireGuardPeerRequest | null {
  const body: WireGuardPeerRequest = { name: after.name.trim() };
  let changed = body.name !== before.name;
  if (after.server !== before.server) { body.server = after.server || null; changed = true; }
  if (after.public_key.trim() !== before.public_key) { body.public_key = after.public_key.trim(); changed = true; }
  if (after.allowed.trim() !== before.allowed) { body.tunnel_address = after.allowed.trim(); changed = true; }
  if (after.endpoint.trim() !== before.endpoint) { Object.assign(body, splitEndpoint(after.endpoint)); changed = true; }
  if (after.keepalive !== before.keepalive) { body.keepalive = after.keepalive; changed = true; }
  if (after.enabled !== before.enabled) { body.enabled = after.enabled; changed = true; }
  return changed ? body : null;
}

export type OpenVpnForm = {
  description: string; role: string; protocol: string; port: number; enabled: boolean;
  tunnel_network: string; remote: string; certificate: string;
};

/**
 * An OpenVPN instance row. OPNsense lists a server's tunnel as `server` (or `tunnel_network`) and the protocol as
 * `proto`; pfSense sends `tunnel_network`, `remote` for a client and the protocol in capitals (`UDP4`). Neither lists
 * the certificate, so the form starts without one and the edit keeps the instance's own unless one is picked.
 */
export function openVpnFormFromRow(row: Record<string, unknown>): OpenVpnForm {
  return {
    description: text(row.description, row.name),
    role: text(row.role).toLowerCase() === 'client' ? 'client' : 'server',
    protocol: text(row.protocol, row.proto).toLowerCase() || 'udp',
    port: num(row.port) ?? 1194,
    enabled: flagOn(row.enabled, true),
    tunnel_network: text(row.tunnel_network, row.server),
    remote: text(row.remote),
    certificate: '',
  };
}

/**
 * An instance edit: only what changed (a server's tunnel, a client's server address), never the role (pfSense
 * refuses turning a server into a client). null when nothing did.
 */
export function openVpnChanges(before: OpenVpnForm, after: OpenVpnForm): Partial<OpenVPNInstanceRequest> | null {
  const body: Partial<OpenVPNInstanceRequest> = {};
  if (after.description.trim() !== before.description) body.description = after.description.trim();
  if (after.protocol !== before.protocol) body.protocol = after.protocol;
  if (after.port !== before.port) body.port = after.port;
  if (after.enabled !== before.enabled) body.enabled = after.enabled;
  if (before.role === 'server' && after.tunnel_network.trim() !== before.tunnel_network) body.tunnel_network = after.tunnel_network.trim();
  if (before.role === 'client' && after.remote.trim() !== before.remote) body.remote = after.remote.trim();
  if (after.certificate) body.certificate = after.certificate;
  return Object.keys(body).length ? body : null;
}

// ── OPNsense traffic shaper (the adapter's NormalizedTrafficPipe / Queue / Rule rows) ──

const METRICS = ['Kbit', 'Mbit', 'Gbit'] as const;
export type ShaperMetric = (typeof METRICS)[number];
export type ShaperPipeForm = { description: string; bandwidth: number; bandwidth_metric: ShaperMetric; mask: string; enabled: boolean };

const BITS_PER: Record<string, number> = { bit: 1, kbit: 1e3, mbit: 1e6, gbit: 1e9 };

/**
 * A pipe's bandwidth in bit/s, for sorting: the column shows "512 Kbit/s" and "100 Mbit/s", and sorting that text
 * put the slower pipe first. -1 when the row has no bandwidth or an unknown unit (those sort together at one end).
 */
export function pipeBitsPerSecond(row: Record<string, unknown>): number {
  const raw = String(row.bandwidth_metric ?? row.bandwidthMetric ?? 'Kbit').replace(/\/s$/i, '').toLowerCase();
  const bandwidth = num(row.bandwidth);
  const per = BITS_PER[raw];
  return bandwidth === null || per === undefined ? -1 : bandwidth * per;
}

/**
 * A pipe row, or null when the page cannot edit it: no bandwidth, or a unit the API does not take (OPNsense also
 * has plain bit/s; the request takes Kbit, Mbit or Gbit, and a converted value would change the pipe unasked).
 */
export function shaperPipeFormFromRow(row: Record<string, unknown>): ShaperPipeForm | null {
  const raw = String(row.bandwidth_metric ?? row.bandwidthMetric ?? 'Kbit').replace(/\/s$/i, '').toLowerCase();
  const metric = METRICS.find((m) => m.toLowerCase() === raw);
  const bandwidth = num(row.bandwidth);
  if (!metric || bandwidth === null) return null;
  return { description: text(row.description, row.descr), bandwidth, bandwidth_metric: metric, mask: text(row.mask) || 'none', enabled: flagOn(row.enabled, true) };
}

/** A pipe edit: bandwidth and its unit always (the API requires them), the rest only when changed. */
export function shaperPipeChanges(before: ShaperPipeForm, after: ShaperPipeForm): ShaperPipeRequest | null {
  const body: ShaperPipeRequest = { bandwidth: after.bandwidth, bandwidth_metric: after.bandwidth_metric };
  let changed = after.bandwidth !== before.bandwidth || after.bandwidth_metric !== before.bandwidth_metric;
  if (after.description.trim() !== before.description) { body.description = after.description.trim(); changed = true; }
  if (after.mask.trim() !== before.mask) { body.mask = after.mask.trim() || 'none'; changed = true; }
  if (after.enabled !== before.enabled) { body.enabled = after.enabled; changed = true; }
  return changed ? body : null;
}

export type ShaperQueueForm = { description: string; pipe: string; weight: number; enabled: boolean };

export function shaperQueueFormFromRow(row: Record<string, unknown>): ShaperQueueForm {
  return { description: text(row.description, row.descr), pipe: text(row.pipe), weight: num(row.weight) ?? 100, enabled: flagOn(row.enabled, true) };
}

export function shaperQueueChanges(before: ShaperQueueForm, after: ShaperQueueForm): Partial<ShaperQueueRequest> | null {
  const body: Partial<ShaperQueueRequest> = {};
  if (after.description.trim() !== before.description) body.description = after.description.trim();
  if (after.pipe !== before.pipe) body.pipe = after.pipe;
  if (after.weight !== before.weight) body.weight = after.weight;
  if (after.enabled !== before.enabled) body.enabled = after.enabled;
  return Object.keys(body).length ? body : null;
}

export type ShaperRuleForm = {
  description: string; sequence: number; interface: string; protocol: string; source: string; destination: string;
  target_pipe: string; target_queue: string; enabled: boolean;
  /** in, out or both; null when the row carries no direction (then an edit leaves it as it is). */
  direction: ShaperDirection | null;
};

export type ShaperDirection = 'in' | 'out' | 'both';

/**
 * A shaper rule's direction as the form's choice. The read gives download, upload or both (OPNsense stores in, out
 * or blank, 2ea274694); the write takes in and out as they are. Null when the row says nothing.
 */
export function shaperDirectionFromRow(value: unknown): ShaperDirection | null {
  const d = typeof value === 'string' ? value.toLowerCase() : '';
  if (d === 'download' || d === 'in') return 'in';
  if (d === 'upload' || d === 'out') return 'out';
  if (d === 'both') return 'both';
  return null;
}

/** A rule row. OPNsense's `ip` is every protocol (the form's "any"); an empty source or destination is "any". */
export function shaperRuleFormFromRow(row: Record<string, unknown>): ShaperRuleForm {
  const proto = text(row.protocol, row.proto).toLowerCase();
  return {
    description: text(row.description, row.descr), sequence: num(row.sequence) ?? 1, interface: text(row.interface),
    protocol: !proto || proto === 'ip' ? 'any' : proto, source: text(row.source), destination: text(row.destination),
    target_pipe: text(row.target_pipe), target_queue: text(row.target_queue), enabled: flagOn(row.enabled, true),
    direction: shaperDirectionFromRow(row.direction),
  };
}

/** A rule edit: only what changed; a new target names both fields (one empty), so the old one is not kept. */
export function shaperRuleChanges(before: ShaperRuleForm, after: ShaperRuleForm): Partial<ShaperRuleRequest> | null {
  const body: Partial<ShaperRuleRequest> = {};
  if (after.description.trim() !== before.description) body.description = after.description.trim();
  if (after.sequence !== before.sequence) body.sequence = after.sequence;
  if (after.interface.trim() !== before.interface) body.interface = after.interface.trim();
  if (after.protocol !== before.protocol) body.protocol = after.protocol;
  if (after.source.trim() !== before.source) body.source = after.source.trim() || 'any';
  if (after.destination.trim() !== before.destination) body.destination = after.destination.trim() || 'any';
  if (after.target_pipe !== before.target_pipe || after.target_queue !== before.target_queue) {
    body.target_pipe = after.target_pipe; body.target_queue = after.target_queue;
  }
  if (after.enabled !== before.enabled) body.enabled = after.enabled;
  if (after.direction && after.direction !== before.direction) body.direction = after.direction;
  return Object.keys(body).length ? body : null;
}
