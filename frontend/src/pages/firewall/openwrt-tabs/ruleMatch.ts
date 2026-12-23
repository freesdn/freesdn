// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** What an fw4 rule or port forward matches, as text for the OpenWrt page's lists. */

type Row = Record<string, unknown>;

/** A UCI option as one line: a list option ("198.51.100.7", "198.51.100.8") is separated by spaces, as UCI prints it. */
export function uciText(value: unknown): string {
  if (Array.isArray(value)) return value.map(uciText).filter(Boolean).join(' ');
  return typeof value === 'string' || typeof value === 'number' ? String(value).trim() : '';
}

/** fw4's protocol: none set means TCP and UDP, not any protocol. */
export function protocolText(value: unknown): string {
  return uciText(value) || 'tcp udp';
}

/** "IPv4" or "IPv6" when the row is for one of them only. */
export function familyText(value: unknown): string {
  const family = uciText(value).toLowerCase();
  if (family === 'ipv4' || family === '4') return 'IPv4';
  if (family === 'ipv6' || family === '6') return 'IPv6';
  return '';
}

/** One side of a rule. An empty zone is the router itself; "*" is fw4's own word for any zone. */
export function ruleSide(
  zone: unknown, address: unknown, port: unknown,
  words: { thisRouter: string; port: (value: string) => string },
): string {
  const ports = uciText(port);
  return [uciText(zone) || words.thisRouter, uciText(address), ports && words.port(ports)].filter(Boolean).join(' ');
}

/** fw4 conditions the lists have no place for; the row carries the whole UCI section as `uci_options`. */
const OTHER_CONDITIONS = [
  'icmp_type', 'src_mac', 'ipset', 'mark', 'dscp', 'helper', 'device', 'direction', 'limit', 'limit_burst',
  'start_date', 'stop_date', 'start_time', 'stop_time', 'weekdays', 'utc_time',
];

export function otherConditions(row: Row): string {
  const options = row.uci_options && typeof row.uci_options === 'object' ? (row.uci_options as Row) : {};
  return OTHER_CONDITIONS
    .map((key) => [key, uciText(options[key])])
    .filter(([, value]) => value)
    .map(([key, value]) => `${key}=${value}`)
    .join(', ');
}
