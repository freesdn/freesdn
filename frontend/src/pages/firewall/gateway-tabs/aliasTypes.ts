// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * OPNsense 26.7's alias types (its `Alias.xml`, the backend's `AliasType` since 3862fbd6d). Until then the backend read
 * five of them (internal, networkgroup, asn, authgroup, urljson) as "host"; the table now names each, and the edit
 * dialog keeps a type it cannot offer instead of opening it as "host" (saving would have changed it).
 */
export const OPNSENSE_ALIAS_TYPES = [
  'host', 'network', 'port', 'url', 'urltable', 'urljson', 'geoip', 'mac', 'external', 'dynipv6host',
  'networkgroup', 'asn', 'authgroup', 'internal',
] as const;

const KNOWN: ReadonlySet<string> = new Set(OPNSENSE_ALIAS_TYPES);

/** The i18n key (firewall namespace) naming an alias type, or null for a type this list does not know. */
export function aliasTypeKey(type: unknown): string | null {
  return typeof type === 'string' && KNOWN.has(type) ? `GatewayAliasesTab.types.${type}` : null;
}
