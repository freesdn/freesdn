// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/**
 * The entries of a firewall alias as the vendor sent them. OPNsense and pfSense send `content` (a list or a
 * comma-separated string), OpenWrt sends `entries` (its fw4 address set), MikroTik `members`. Reading only
 * `content` showed an OpenWrt alias with no entries and opened it for edit with an empty list.
 */
export function aliasEntries(row: Record<string, unknown> | null | undefined): string[] {
  if (!row) return [];
  const raw = row.content ?? row.entries ?? row.members;
  const list = Array.isArray(raw) ? raw : typeof raw === 'string' ? raw.split(',') : [];
  return list.map((v) => String(v ?? '').trim()).filter(Boolean);
}

/** The address family of an OpenWrt set, as people write it. */
export function aliasFamilyLabel(family: unknown): string | null {
  const v = String(family ?? '').trim().toLowerCase();
  if (!v) return null;
  if (v.includes('6')) return 'IPv6';
  if (v.includes('4')) return 'IPv4';
  return null;
}

/** OpenWrt aliases are fw4 address sets: the adapter refuses any type but these two. */
export const OPENWRT_ALIAS_TYPES = ['host', 'network'] as const;

/** pfSense's REST API takes these three (backend pfsense/adapter.py); it answers any other type with an error. */
export const PFSENSE_ALIAS_TYPES = ['host', 'network', 'port'] as const;
