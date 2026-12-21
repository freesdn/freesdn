// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The `system` part of a gateway's live status as labelled rows. pfSense's get_live_status carries pfREST's
 * /status/system there (platform, cpu_model, cpu_usage, mem_usage, temp_c...), which the overview printed under its
 * raw keys. OPNsense's carries its system status widget (metadata.system.message, e.g. "No pending messages"). Only
 * keys the gateway sent become rows; a value of the wrong type is left out, not guessed.
 */
import { formatDecimal, formatMeasure } from '@/lib/number';

export type LiveSystemRow = { key: string; value: string };

const num = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);
const pct = (v: unknown) => (num(v) && v >= 0 && v <= 100 ? `${formatDecimal(v, Number.isInteger(v) ? 0 : 1)}%` : null);

/** Rows in reading order; labels are i18n keys under GatewayOverviewTab.liveStatus.system. */
export function liveSystemRows(system: unknown, yes: string, no: string): LiveSystemRow[] {
  if (!system || typeof system !== 'object' || Array.isArray(system)) return [];
  const s = system as Record<string, unknown>;
  const meta = s.metadata && typeof s.metadata === 'object' ? (s.metadata as Record<string, unknown>).system : undefined;
  const message = meta && typeof meta === 'object' ? (meta as Record<string, unknown>).message : undefined;
  const rows: Array<[string, string | null]> = [
    ['messages', typeof message === 'string' && message ? message : null],
    ['platform', typeof s.platform === 'string' && s.platform ? s.platform : null],
    ['cpu', typeof s.cpu_model === 'string' && s.cpu_model
      ? (num(s.cpu_count) && s.cpu_count > 0 ? `${s.cpu_model} × ${s.cpu_count}` : s.cpu_model)
      : null],
    ['cpuUsage', pct(s.cpu_usage)],
    ['loadAverage', Array.isArray(s.cpu_load_avg) && s.cpu_load_avg.length > 0 && s.cpu_load_avg.every(num)
      ? (s.cpu_load_avg as number[]).map((v) => formatDecimal(v, 2)).join(' / ')
      : null],
    ['memory', pct(s.mem_usage)],
    ['swap', pct(s.swap_usage)],
    ['disk', pct(s.disk_usage)],
    ['mbuf', pct(s.mbuf_usage)],
    ['temperature', num(s.temp_c) ? formatMeasure(s.temp_c, '°C') : null],
    ['uptime', typeof s.uptime === 'string' && s.uptime ? s.uptime : null],
    ['kernelPti', typeof s.kernel_pti === 'boolean' ? (s.kernel_pti ? yes : no) : null],
    ['mdsMitigation', typeof s.mds_mitigation === 'string' && s.mds_mitigation ? s.mds_mitigation : null],
  ];
  return rows.filter((r): r is [string, string] => r[1] != null).map(([key, value]) => ({ key, value }));
}

/**
 * What the overview still shows as raw: the reply minus the parts shown elsewhere. `interfaces` (OPNsense's counters,
 * pfSense's /status/interfaces) is on the Interfaces tab, `gateways` in the WAN gateway health card above.
 */
export function liveStatusRest(liveStatus: Record<string, unknown>, systemShown: boolean): Record<string, unknown> {
  const rest: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(liveStatus)) {
    // gateway_id, vendor and is_online repeat the page header; system is shown as rows when it was read.
    if (k === 'gateway_id' || k === 'vendor' || k === 'is_online' || k === 'interfaces' || k === 'gateways') continue;
    if (k === 'system' && systemShown) continue;
    rest[k] = v;
  }
  return rest;
}
