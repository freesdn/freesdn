// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What a row is called in a question about it. Vendors name the same field differently: OPNsense says `mac_address`,
 *  `ip_address` and `hostname` where pfSense says `mac`, `ipaddr` and `host`. */

import { hostPort } from '@/lib/hostUrl';
import { openWrtRouteNetwork } from './gatewayRowForms';
import { vendorWord } from './vendorWords';

type Row = Record<string, unknown>;

const joined = (parts: unknown[], by: string) => parts.filter(Boolean).join(by);

export const hostOverrideName = (row: Row) => String(row.fqdn || joined([row.hostname || row.host, row.domain], '.'));

export const reservationName = (row: Row) =>
  joined([row.mac_address || row.mac, row.ip_address || row.ipaddr || row.ip], ' → ') || String(row.hostname || '');

const one = (value: unknown) => (Array.isArray(value) ? value.join(', ') : String(value ?? '')).trim();
type T = (key: string) => string;
const address = (t: T, value: unknown) => vendorWord(t, 'match', one(value) || 'any');
/** An address and its port as the tables show them; an IPv6 address is bracketed when a port follows. */
export const endpointText = (t: T, value: unknown, port: unknown) => hostPort(address(t, value), one(port) || null);

/* A row without a description is called by what the table shows of it: the id a write names it by (a UUID, a tracker
 * number, pfSense's `pfref.eyJ...`) stands nowhere on the page. */

export const ruleName = (t: T, row: Row) =>
  one(row.description || row.descr || row.comment) ||
  joined([
    one(row.action ?? row.type),
    `${endpointText(t, row.source_net || row.source, row.source_port)} → ${endpointText(t, row.destination_net || row.destination, row.destination_port)}`,
  ], ' ');

export const natRuleName = (t: T, row: Row) =>
  one(row.description || row.comment) ||
  joined([`${address(t, row.source || row.src_address)} → ${address(t, row.destination || row.dst_address)}`, one(row.target || row.to_addresses)], ' → ');

export const portForwardName = (t: T, row: Row) =>
  one(row.description) ||
  joined([
    joined([one(row.protocol), one(row.dst_port || row.destination_port)], ' '),
    endpointText(t, row.target_ip || row.target, row.target_port || row.local_port),
  ], ' → ');

/** An OpenWrt source NAT: its name, or the source it rewrites and to what. */
export const openWrtSnatName = (t: T, row: Row) =>
  one(row.name || row.description) || joined([endpointText(t, row.src_ip, row.src_port), one(row.src_dip)], ' → ');

export const openWrtRouteName = (row: Row) => one(row.description) || openWrtRouteNetwork(row) || one(row.interface);
