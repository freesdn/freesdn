// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/**
 * Read an on/off field as the vendor sent it. OPNsense and OpenWrt send `"1"` / `"0"`, MikroTik `"true"` /
 * `"false"` (and `"yes"` / `"no"`), pfSense and FreeSDN booleans. Reading such a field as a plain truthy value
 * shows `"0"` as on, and `value !== false` does the same; both made a disabled OPNsense entry look (and, in an
 * edit dialog, save as) enabled.
 *
 * `fallback` answers a missing or unknown value: `true` where the vendor omits the field on enabled entries.
 */
export function flagOn(value: unknown, fallback = false): boolean {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return value !== 0;
  if (typeof value === 'string') {
    const v = value.trim().toLowerCase();
    if (['1', 'true', 'yes', 'on', 'enabled'].includes(v)) return true;
    if (['0', 'false', 'no', 'off', 'disabled'].includes(v)) return false;
  }
  return fallback;
}
