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
