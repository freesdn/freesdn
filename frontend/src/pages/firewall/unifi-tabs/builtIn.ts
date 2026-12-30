// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/**
 * Whether an entry is UniFi's own, which the controller does not delete: a predefined firewall policy (`predefined`) or
 * NAT rule (`is_predefined`), a default zone (`default_zone`), or the default network, port profile or WLAN group
 * (`attr_no_delete`).
 */
export function isBuiltIn(row: object): boolean {
  const r = row as Record<string, unknown>;
  return [r.predefined, r.is_predefined, r.default_zone, r.attr_no_delete].includes(true);
}
