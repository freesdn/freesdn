// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Writes counts in the reader's number format ("2,184 states", "12.345 entradas", "12,345 条") while every other
 * placeholder keeps its raw value: an ID, port, VLAN, year or version must never gain a separator ("VLAN 1,001").
 * `count` (i18next's plural key) and the names in QUANTITY_KEYS always hold a quantity. With `alwaysFormat` i18next
 * hands every value here; only a finite number under one of those keys is formatted. Strings do not name formats; a
 * `{{x, number}}` one would still be formatted, and an unknown format name leaves the value as it is.
 */
import type { FormatterModule } from 'i18next';
import { formatLocale } from './formatLocale';

const cache = new Map<string, Intl.NumberFormat>();

function numberFormat(lng: string | undefined): Intl.NumberFormat {
  // The same locale as every other number on the page (formatLocale.ts): en-GB stays en-GB.
  const key = formatLocale(lng);
  let nf = cache.get(key);
  if (!nf) {
    try {
      nf = new Intl.NumberFormat(key);
    } catch {
      nf = new Intl.NumberFormat('en');
    }
    cache.set(key, nf);
  }
  return nf;
}

/**
 * Placeholder names that only ever hold a quantity or a duration ("{{events}} events / {{errors}} errors", "{{online}}
 * of {{total}}"), formatted like `count`. A name that can label one thing (`n` in "Port {{n}}", `id`, `vmid`, `port`,
 * `vlanId`, `index`, `page`, `version`, `value`) is not here and stays raw. Strings (already formatted) pass through.
 */
export const QUANTITY_KEYS: ReadonlySet<string> = new Set([
  'count', 'total', 'limit', 'online', 'offline', 'up', 'down', 'active', 'running', 'healthy', 'degraded', 'critical',
  'failed', 'failures', 'succeeded', 'ok', 'skipped', 'completed', 'pending', 'shown', 'selected', 'omitted',
  'added', 'removed', 'updated', 'deleted', 'verified', 'scanned', 'observed', 'expected', 'measured', 'reachable',
  'managed', 'unmanaged', 'upToDate', 'alreadyLinked', 'unread', 'errors', 'events', 'entries', 'runs', 'steps', 'ops',
  'devices', 'deviceCount', 'controllers', 'sites', 'siteCount', 'hosts', 'clients', 'sessions', 'vlans', 'subnets',
  'tagged', 'untagged', 'trunks', 'disks', 'instances', 'modules', 'extensions', 'ringGroups', 'sources', 'workers',
  'ms', 'seconds', 'minutes', 'hours', 'days', 'age',
]);

export function formatInterpolation(
  value: unknown,
  format: string | undefined,
  lng: string | undefined,
  options?: { interpolationkey?: string },
): unknown {
  if (typeof value !== 'number' || !Number.isFinite(value)) return value;
  if (format ? format.trim() === 'number' : QUANTITY_KEYS.has(options?.interpolationkey ?? '')) {
    return numberFormat(lng).format(value);
  }
  return value;
}

export const countFormatter: FormatterModule = {
  type: 'formatter',
  init() {},
  add() {},
  addCached() {},
  format: (value, format, lng, options) =>
    formatInterpolation(value, format, lng, options as { interpolationkey?: string }) as string,
};
