// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What a row is called in a question about it. Vendors name the same field differently: OPNsense says `mac_address`,
 *  `ip_address` and `hostname` where pfSense says `mac`, `ipaddr` and `host`. */

type Row = Record<string, unknown>;

const joined = (parts: unknown[], by: string) => parts.filter(Boolean).join(by);

export const hostOverrideName = (row: Row) => String(row.fqdn || joined([row.hostname || row.host, row.domain], '.'));

export const reservationName = (row: Row) =>
  joined([row.mac_address || row.mac, row.ip_address || row.ipaddr || row.ip], ' → ') || String(row.hostname || '');
