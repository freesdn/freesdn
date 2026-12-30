// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A network scan in demo mode: it runs for a few seconds and finds the demo devices whose address is in the targets,
 * and a few hosts that are not in FreeSDN yet.
 *
 * The page asked for the progress of a scan the demo never started, got an empty answer and crashed on its missing
 * status. Typed against the backend schemas (app/schemas/discovery.py); scans last for this visit.
 */
import type { ApiSchemas as S } from '@/lib/api/generated';
import { devices } from './fixtures';

const SCAN_MS = 4_000;

interface DemoScan { id: string; targets: string[]; startedAt: number; cancelledAt?: number }
const scans: DemoScan[] = [];

const toNumber = (ip: string) => ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);

/** First and last address of a target: 10.0.0.0/24, 10.0.0.1-50 or one address. */
function bounds(target: string): [number, number] {
  const [base, prefix] = target.split('/');
  if (prefix) {
    const size = 2 ** (32 - Number(prefix));
    const first = Math.floor(toNumber(base) / size) * size;
    return [first, first + size - 1];
  }
  const [from, to] = target.split('-');
  if (!to) return [toNumber(from), toNumber(from)];
  return [toNumber(from), toNumber(to.includes('.') ? to : `${from.slice(0, from.lastIndexOf('.') + 1)}${to}`)];
}

/** Hosts that are not in the demo's inventory: a scan of known devices only would leave nothing to adopt. */
const newHosts = [
  { ip_address: '10.10.0.60', mac_address: '02:00:00:20:00:60', name: 'hq-printer-01', manufacturer: 'hp', device_type: 'printer' },
  { ip_address: '10.10.0.61', mac_address: '02:00:00:20:00:61', name: 'hq-meeting-tv', manufacturer: 'samsung', device_type: 'unknown' },
  { ip_address: '10.30.12.5', mac_address: '02:00:00:aa:bb:cc', name: 'branch-printer-01', manufacturer: 'xerox', device_type: 'printer' },
];

function hosts(scan: DemoScan): S['DiscoveredHostSchema'][] {
  const ranges = scan.targets.map(bounds);
  return [...newHosts, ...devices]
    .filter((d) => d.ip_address && ranges.some(([a, b]) => toNumber(String(d.ip_address)) >= a && toNumber(String(d.ip_address)) <= b))
    .map((d) => ({
      ip_address: String(d.ip_address),
      mac_address: d.mac_address,
      hostname: d.name,
      vendor: d.manufacturer,
      vendor_confidence: 90,
      device_type: d.device_type,
      device_type_confidence: 90,
      open_ports: [443],
      // The server says so when a driver fits the host.
      is_manageable: d.manufacturer != null,
      discovered_via: ['tcp_scan'],
    }));
}

function state(scan: DemoScan) {
  const end = scan.cancelledAt ?? Date.now();
  const share = Math.min(1, (end - scan.startedAt) / SCAN_MS);
  return { share, status: scan.cancelledAt ? 'cancelled' : share < 1 ? 'running' : 'completed' };
}

/** POST /discovery/scan and /discovery/scan/{id}/cancel; undefined for any other write. */
export function demoScanWrite(path: string, body: unknown): unknown {
  if (path === '/discovery/scan') {
    const request = (typeof body === 'string' ? JSON.parse(body) : body) as { targets?: string[] };
    const scan: DemoScan = { id: `demo-scan-${scans.length + 1}`, targets: request.targets ?? [], startedAt: Date.now() };
    scans.unshift(scan);
    const started: S['ScanStartedResponse'] = {
      scan_id: scan.id, status: 'running', message: 'Demo scan of the demo devices. No network is touched.', total_targets: scan.targets.length,
    };
    return started;
  }
  const cancel = /^\/discovery\/scan\/([^/]+)\/cancel$/.exec(path);
  const scan = cancel && scans.find((s) => s.id === cancel[1]);
  if (!scan) return undefined;
  if (state(scan).status === 'running') scan.cancelledAt = Date.now();
  return { scan_id: scan.id, status: state(scan).status };
}

/** The reads that go with it; undefined when the path is not one of them. */
export function demoScanRead(path: string): unknown {
  if (path === '/discovery/scans/history') {
    return scans.map((scan) => ({
      scan_id: scan.id,
      status: state(scan).status,
      started_at: new Date(scan.startedAt).toISOString(),
      targets: scan.targets,
      total_discovered: Math.round(hosts(scan).length * state(scan).share),
      progress: Math.round(state(scan).share * 100),
    }));
  }
  const match = /^\/discovery\/scan\/([^/]+)\/(progress|results)$/.exec(path);
  const scan = match && scans.find((s) => s.id === match[1]);
  if (!scan) return undefined;
  const { share, status } = state(scan);
  const all = hosts(scan);
  const found = all.slice(0, Math.round(all.length * share));
  const elapsed = (SCAN_MS * share) / 1000;
  const started_at = new Date(scan.startedAt).toISOString();
  if (match[2] === 'progress') {
    const total = scan.targets.map(bounds).reduce((n, [a, b]) => n + (b - a + 1), 0);
    const progress: S['ScanProgressSchema'] = {
      scan_id: scan.id, status, started_at, elapsed_seconds: elapsed,
      current_phase: share < 0.2 ? 'protocol_discovery' : share < 0.8 ? 'port_scanning' : 'hostname_resolution',
      progress_pct: Math.round(share * 100), phase_progress: Math.round(share * 100),
      total_hosts: total, scanned_hosts: Math.round(total * share), discovered_hosts: found.length,
      hosts_found: found.map((h) => h.ip_address), errors: [],
    };
    return progress;
  }
  const results: S['ScanResultsSchema'] = {
    scan_id: scan.id, status, started_at, completed_at: status === 'running' ? null : new Date(scan.startedAt + elapsed * 1000).toISOString(),
    elapsed_seconds: elapsed, total_targets: scan.targets.length, total_discovered: found.length, total_manageable: found.filter((h) => h.is_manageable).length, devices: found, errors: [],
  };
  return results;
}
