// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/**
 * The fw4 values the OpenWrt rule and port-forward dialogs offer. They were free text ("ACCEPT | DROP | REJECT",
 * "tcp | udp | icmp"), so a typo reached the router as an option fw4 ignores or refuses at reload.
 */
export const RULE_TARGETS = ['ACCEPT', 'DROP', 'REJECT'] as const;

/** fw4 `proto` values, with the label key each shows as. `tcp udp` is fw4's own default for a rule. */
export const RULE_PROTOCOLS = [
  { value: 'tcp udp', labelKey: 'tcpUdp' },
  { value: 'tcp', labelKey: 'tcp' },
  { value: 'udp', labelKey: 'udp' },
  { value: 'icmp', labelKey: 'icmp' },
  { value: 'all', labelKey: 'any' },
] as const;

export const FORWARD_PROTOCOLS = RULE_PROTOCOLS.filter((p) => p.value !== 'icmp' && p.value !== 'all');

/** A port means nothing to fw4 for ICMP or any protocol: the field is off and nothing is sent. */
export function protocolTakesPort(proto: string): boolean {
  return proto.split(/\s+/).every((p) => p === 'tcp' || p === 'udp');
}

/** The zone names this router already uses, for the zone fields' suggestions. */
export function knownZones(...lists: ReadonlyArray<ReadonlyArray<Record<string, unknown>> | undefined>): string[] {
  const zones = new Set<string>(['lan', 'wan']);
  for (const list of lists) {
    for (const row of list ?? []) {
      for (const key of ['src', 'dest']) {
        const v = row[key];
        if (typeof v === 'string' && v.trim() && v !== '*') zones.add(v.trim());
      }
    }
  }
  return [...zones].sort();
}

/** A staged payload without the fields left empty: an empty option is not "no value" to UCI. */
export function withoutEmpty<T extends Record<string, unknown>>(draft: T): Partial<T> {
  return Object.fromEntries(Object.entries(draft).filter(([, v]) => !(typeof v === 'string' && v.trim() === ''))) as Partial<T>;
}
