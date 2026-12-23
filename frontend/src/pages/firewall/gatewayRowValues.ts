// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What a gateway row holds that its edit form has no box for, read from the row as the API sends it. The form names it.
 * An edit leaves it as it is (backend gateway_bodies.py), except for the record types the API does not write.
 */
type Row = Record<string, unknown> | null | undefined;

const text = (value: unknown): string => String(value ?? '').trim();

/** Every address of a DNS host override: pfSense keeps a list in `ip`, OPNsense one `server`. */
export function hostOverrideAddresses(row: Row): string[] {
  if (!row) return [];
  const raw = row.server || row.ip || row.value;
  return (Array.isArray(raw) ? raw : [raw]).map(text).filter(Boolean);
}

/** The record types the host override form can write: the API makes the type from the address. */
export const ADDRESS_RECORDS: readonly string[] = ['A', 'AAAA'];

/**
 * The record type of a host override. OPNsense keeps it in the row's `raw.rr`, as `MX` or as `MX (Mail server)`; the
 * row's own `record_type` is always "A", whatever the record is. pfSense has address records only, so there the
 * addresses say it ("A, AAAA" for a name with both).
 */
export function hostOverrideType(row: Row): string {
  const raw = (row?.raw ?? null) as Row;
  const rr = /^[A-Za-z]+/.exec(text(raw?.rr))?.[0];
  if (rr) return rr.toUpperCase();
  const types = new Set(hostOverrideAddresses(row).map((address) => (address.includes(':') ? 'AAAA' : 'A')));
  return [...types].sort().join(', ') || 'A';
}

/** Whether the form can hold the row's type: "A", "AAAA", or both for a pfSense name with several addresses. */
export function isAddressRecord(row: Row): boolean {
  return hostOverrideType(row).split(', ').every((type) => ADDRESS_RECORDS.includes(type));
}

/**
 * The address a port forward answers on when it is not the interface's own (`wan:ip` on pfSense, `wanip` on OPNsense),
 * else null. The API has no field for it: a new forward answers on the interface's own address, an edit keeps the other.
 */
export function otherForwardDestination(row: Row): string | null {
  if (!row) return null;
  const destination = text(row.destination_net || row.destination || row.dst_address);
  if (!destination) return null;
  const own = text(row.interface || 'wan').toLowerCase();
  return [`${own}:ip`, `${own}ip`].includes(destination.toLowerCase()) ? null : destination;
}

/** The interface of a DHCP static mapping, or '' when the row names none (OPNsense places it by the address). */
export function staticMappingInterface(row: Row): string {
  return text(row?.interface || row?.parent_id);
}
