// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Demo answers for a gateway's ping, traceroute and DNS lookup, in each vendor's shape as the gateway service
 * returns it (`{gateway_id, vendor, result}`): OPNsense a ping summary and traceroute hops, pfSense the same ping
 * summary read from its ping output, with the output (since cabe5812f; it has no traceroute or DNS lookup endpoint),
 * MikroTik RouterOS's own rows. A `.invalid` name (RFC 2606) is one pfSense cannot resolve. Documentation addresses
 * only.
 */
import { firewallDemoIds } from './fixtures';

const VENDOR: Record<string, string> = {
  [firewallDemoIds.gwOpnsense]: 'opnsense',
  [firewallDemoIds.gwPfsense]: 'pfsense',
  [firewallDemoIds.gwMikrotik]: 'mikrotik',
};

const DIAG = /^\/firewall\/gateways\/([^/]+)\/diagnostics\/(ping|traceroute|dns-lookup)$/;

function opnsense(kind: string, host: string) {
  if (kind === 'ping') {
    return { target: host, packets_sent: 4, packets_received: 4, loss_pct: 0, min_ms: 0.41, avg_ms: 0.58, max_ms: 0.92, stddev_ms: 0.19, error: null };
  }
  if (kind === 'traceroute') {
    return {
      target: host,
      notice: '',
      hops: [
        { hop: 1, address: '198.51.100.1', host: 'isp-gw.example.test', as: 'AS64500', probes: '1.2 ms 1.1 ms 1.3 ms' },
        { hop: 2, address: '198.51.100.33', host: null, as: 'AS64500', probes: '4.8 ms 4.6 ms 5.0 ms' },
        { hop: 3, address: host, host: null, as: null, probes: '6.1 ms 6.0 ms 6.4 ms' },
      ],
    };
  }
  // dns_answer (opnsense/diagnostic_reads.py): an address is looked up in reverse (one PTR row), a name forward.
  if (/^[\d.]+$|:/.test(host)) {
    return { hostname: host, results: [{ type: 'PTR', name: host, ttl: '', value: 'host.example.test' }] };
  }
  return {
    hostname: host,
    results: [
      { type: 'A', name: `${host}.`, ttl: '300', value: '192.0.2.80' },
      { type: 'AAAA', name: `${host}.`, ttl: '300', value: '2001:db8::80' },
    ],
    server: '127.0.0.1',
    query_time: '1 msec',
  };
}

function pfsense(kind: string, host: string) {
  if (kind === 'ping') {
    // The adapter's answer (pfsense/adapter.py run_ping): figures read from FreeBSD ping's summary, the output kept;
    // a run that sent nothing fails in the box's own words.
    if (host.endsWith('.invalid')) {
      return { error: `Ping to ${host} failed: cannot resolve ${host}: Name does not resolve` };
    }
    return {
      target: host, packets_sent: 2, packets_received: 2, loss_pct: 0, min_ms: 0.655, avg_ms: 0.684, max_ms: 0.712, stddev_ms: 0.028,
      error: null,
      output: `PING ${host} (${host}): 56 data bytes\n64 bytes from ${host}: icmp_seq=0 ttl=63 time=0.712 ms\n`
        + `64 bytes from ${host}: icmp_seq=1 ttl=63 time=0.655 ms\n\n--- ${host} ping statistics ---\n`
        + '2 packets transmitted, 2 packets received, 0.0% packet loss\nround-trip min/avg/max/stddev = 0.655/0.684/0.712/0.028 ms',
    };
  }
  return { error: `pfSense REST API v2 has no ${kind === 'traceroute' ? 'traceroute' : 'DNS lookup'} endpoint` };
}

function mikrotik(kind: string, host: string) {
  if (kind === 'traceroute') {
    return {
      target: host,
      results: [
        { address: '10.0.0.1', loss: '0%', sent: '3', last: '0.4ms', avg: '0.5ms', best: '0.4ms', worst: '0.6ms', status: '' },
        { address: host, loss: '0%', sent: '3', last: '3.9ms', avg: '4.1ms', best: '3.9ms', worst: '4.4ms', status: '' },
      ],
    };
  }
  const rows = [0, 1, 2].map((seq) => ({ seq: String(seq), host, size: '56', ttl: '63', time: `${(0.6 + seq * 0.1).toFixed(1)}ms` }));
  return { target: host, results: rows };
}

/** The demo's answer for a diagnostics POST, or null when the path is not one. */
export function demoGatewayDiagnostic(path: string, body: unknown): Record<string, unknown> | null {
  const m = DIAG.exec(path);
  if (!m) return null;
  const [, id, kind] = m;
  const vendor = VENDOR[id] ?? 'opnsense';
  const data = (typeof body === 'string' ? safeJson(body) : body) as { host?: string; hostname?: string } | null;
  const host = String(data?.host ?? data?.hostname ?? '192.0.2.1').trim() || '192.0.2.1';
  const result = vendor === 'pfsense' ? pfsense(kind, host) : vendor === 'mikrotik' ? mikrotik(kind, host) : opnsense(kind, host);
  return { gateway_id: id, vendor, result };
}

function safeJson(s: string): unknown {
  try {
    return JSON.parse(s);
  } catch {
    return null;
  }
}
