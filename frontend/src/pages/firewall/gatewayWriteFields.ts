import type { WireGuardPeerRequest } from '@/lib/api/types';

/** The first entry of a list-valued vendor field (pfSense host override `ip`), or the value itself. */
export function firstOf(value: unknown): string {
  return String((Array.isArray(value) ? value[0] : value) ?? '');
}

/** Unbound (OPNsense, pfSense) names a non-standard DNS port as `server@port`. */
export function withPort(server: string, port: number): string {
  return port && port !== 53 ? `${server}@${port}` : server;
}

/** The reverse of `withPort`: `192.0.2.53@5353` is server 192.0.2.53, port 5353. */
export function splitPort(value: string): { server: string; port: number } {
  const at = value.lastIndexOf('@');
  const port = at > 0 ? parseInt(value.slice(at + 1), 10) : NaN;
  return Number.isInteger(port) ? { server: value.slice(0, at), port } : { server: value, port: 53 };
}

/** `host:port`, `[v6]:port` or a bare host, as the API's `endpoint_address` / `endpoint_port`. */
export function splitEndpoint(value: string): Pick<WireGuardPeerRequest, 'endpoint_address' | 'endpoint_port'> {
  const text = value.trim();
  const match = /^\[([^\]]+)\]:(\d+)$/.exec(text) || /^([^:]+):(\d+)$/.exec(text);
  if (match) return { endpoint_address: match[1], endpoint_port: parseInt(match[2], 10) };
  return { endpoint_address: text.replace(/^\[(.*)\]$/, '$1') || null, endpoint_port: null };
}

/**
 * WireGuard servers from the gateway's WireGuard table as choices for a peer: the
 * value is the row id the VPN tab uses (`uuid` on OPNsense, `id` on OpenWrt).
 */
export function wireGuardServerOptions(rows: unknown): { value: string; label: string }[] {
  if (!Array.isArray(rows)) return [];
  return rows.flatMap((row) => {
    if (!row || typeof row !== 'object') return [];
    const r = row as Record<string, unknown>;
    const value = String(r.uuid || r.id || r.name || '');
    return value ? [{ value, label: String(r.name || value) }] : [];
  });
}

/**
 * Certificates an OpenVPN instance can use, from the gateway's trust store: the value
 * is the certificate's reference id (what OPNsense links an instance's `cert` by).
 * Only those signed by a CA in the store: OPNsense refuses the others ("Unable to
 * locate a CA for this certificate", lab 26.7), such as its own web GUI certificate.
 */
export function openVpnCertificateOptions(rows: unknown): { value: string; label: string }[] {
  if (!Array.isArray(rows)) return [];
  return rows.flatMap((row) => {
    if (!row || typeof row !== 'object') return [];
    const r = row as Record<string, unknown>;
    const value = typeof r.refid === 'string' ? r.refid : '';
    if (!value || !r.caref) return [];
    return [{ value, label: String(r.descr || value) }];
  });
}

/**
 * Traffic shaper pipes or queues as choices: the value is the row's uuid (what
 * OPNsense links a queue's pipe and a rule's target by), the label its description.
 */
export function shaperOptions(rows: unknown): { value: string; label: string }[] {
  if (!Array.isArray(rows)) return [];
  return rows.flatMap((row) => {
    if (!row || typeof row !== 'object') return [];
    const r = row as Record<string, unknown>;
    const value = String(r.uuid || r.id || '');
    return value ? [{ value, label: String(r.description || r.descr || value) }] : [];
  });
}

/** The description of the pipe or queue with this uuid; the uuid when unknown, '-' for none. */
export function shaperLabel(rows: unknown, id: unknown): string {
  const key = String(id || '');
  if (!key) return '-';
  return shaperOptions(rows).find((o) => o.value === key)?.label ?? key;
}

/** OPNsense's IDS pattern matchers (`MPMAlgo`); `default` is its blank choice. */
export const IDS_MATCHERS = ['default', 'ac', 'ac-ks', 'hs'] as const;

/** The matcher choice for a value the IDS reader returned (older readers sent Suricata's names). */
export function idsMatcher(value: unknown): (typeof IDS_MATCHERS)[number] {
  const v = String(value ?? '').toLowerCase();
  const known: Record<string, (typeof IDS_MATCHERS)[number]> = { 'aho-corasick': 'ac', hyperscan: 'hs' };
  return known[v] ?? IDS_MATCHERS.find((m) => m === v) ?? 'default';
}
