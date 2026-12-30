// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Lenient checks for address, port and MAC fields in the gateway write dialogs.
 *
 * The rule, NAT, route, DNS, DHCP and VPN request schemas take any text, so a typo such as `192.168.1` or
 * `10.0.0.0/33` went to the firewall, which refused it (or kept it as an alias name). The same fields also take
 * vendor words that are not addresses: aliases and gateway names (`LAN_NET`, `WAN_DHCP`), `any`, a leading `!`,
 * ranges (`10.0.0.1-10.0.0.9`), service names (`https`). So only text that is plainly an address, a port or a MAC
 * and is malformed counts as a problem; anything else passes and the device decides.
 */

/**
 * `singlePort` is stricter than `port`: one number from 1 to 65535, for a field that takes no name or range.
 * `dialNumber`, `callerIdNumber` and `pin` are the PBX API's own patterns (extension and ring group numbers: digits, up
 * to 20; caller ID number: digits, "*", "#" or "+", up to 20; voicemail PIN: 4 to 10 digits). The server refused
 * anything else only after Create, with a raw pattern message. `callFrom` and `callTo` are a call's extension (letters,
 * digits, "*" or "#", up to 20) and destination (the same and "+", up to 40).
 * `hostAddress`, `netmask` and `networkList` are for FreeSDN's own records, whose API refuses names there
 * (backend/app/core/changed_values.py): one address without a prefix, a mask or a prefix length, and networks with
 * commas between them.
 */
export type NetCheck =
  | 'address' | 'addressList' | 'port' | 'singlePort' | 'mac'
  | 'dialNumber' | 'callerIdNumber' | 'pin' | 'callFrom' | 'callTo'
  | 'hostAddress' | 'netmask' | 'networkList';

const OCTET = '(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IPV4 = new RegExp(`^${OCTET}(\\.${OCTET}){3}$`);

function ipv6Ok(ip: string): boolean {
  try {
    // The URL parser knows every IPv6 spelling (`::`, embedded IPv4, zero compression).
    new URL(`http://[${ip}]/`);
    return true;
  } catch {
    return false;
  }
}

/** One address, network or name. False only for a plainly malformed IPv4 or IPv6 address or prefix. */
export function addressOk(raw: string): boolean {
  const v = raw.trim().replace(/^!/, '');
  if (!v || v.toLowerCase() === 'any') return true;
  const [ip, prefix, ...rest] = v.split('/');
  if (/^[\d./]+$/.test(v)) {
    if (rest.length > 0 || !IPV4.test(ip)) return false;
    return prefix === undefined || (/^\d{1,2}$/.test(prefix) && Number(prefix) <= 32);
  }
  if (v.includes(':') && /^[0-9a-f:./]+$/i.test(v)) {
    if (rest.length > 0 || !ipv6Ok(ip)) return false;
    return prefix === undefined || (/^\d{1,3}$/.test(prefix) && Number(prefix) <= 128);
  }
  return true;
}

function portOk(raw: string): boolean {
  const v = raw.trim();
  if (!v || v.toLowerCase() === 'any') return true;
  const inRange = (s: string) => Number(s) >= 1 && Number(s) <= 65535;
  if (/^\d+$/.test(v)) return inRange(v);
  const range = v.match(/^(\d+)\s*[:-]\s*(\d+)$/);
  if (range) return inRange(range[1]) && inRange(range[2]) && Number(range[1]) <= Number(range[2]);
  return true;
}

function singlePortOk(raw: string): boolean {
  const v = raw.trim();
  return !v || (/^\d+$/.test(v) && Number(v) >= 1 && Number(v) <= 65535);
}

function macOk(raw: string): boolean {
  const v = raw.trim();
  return !v || /^[0-9a-f]{2}([:-])[0-9a-f]{2}(\1[0-9a-f]{2}){4}$/i.test(v);
}

/** An IPv6 address may name its zone, as in `fe80::1%eth0`. */
const ipOk = (v: string) => IPV4.test(v) || (v.includes(':') && ipv6Ok(v.replace(/%[^%/]+$/, '')));

const maskBits = (v: string) => (IPV4.test(v) ? v.split('.').map((o) => Number(o).toString(2).padStart(8, '0')).join('') : '');
/** Ones, then zeros. */
const isMask = (v: string) => /^1*0*$/.test(maskBits(v)) && IPV4.test(v);
/** The other way round, as in 0.0.0.255: no netmask, but behind a network the server reads it. */
const isWildcard = (v: string) => /^0*1*$/.test(maskBits(v)) && IPV4.test(v);

function netmaskOk(raw: string): boolean {
  const v = raw.trim().replace(/^\//, '');
  if (!v) return true;
  if (/^\d+$/.test(v)) return Number(v) <= 128;
  return isMask(v);
}

/** The entries of a list with commas, without the empty ones. */
export const listEntries = (v: string) => v.split(',').map((s) => s.trim()).filter(Boolean);

/** What a form adds to a stored list. The server judges only that, so an old entry does not block an edit. */
export const addedEntries = (v: string, stored?: string[] | null) => listEntries(v).filter((e) => !stored?.includes(e)).join(', ');

function networkOk(entry: string): boolean {
  const [ip, prefix, ...rest] = entry.split('/');
  if (rest.length > 0 || !ipOk(ip)) return false;
  if (prefix === undefined) return true;
  return /^\d+$/.test(prefix) ? Number(prefix) <= (ip.includes(':') ? 128 : 32) : !ip.includes(':') && (isMask(prefix) || isWildcard(prefix));
}

const parts = (v: string) => v.split(/[\s,]+/).filter(Boolean);

/** True when the value is plainly malformed for its kind (empty is never a problem; required is checked apart). */
export function netProblem(check: NetCheck, value: unknown): boolean {
  const v = typeof value === 'string' ? value : value == null ? '' : String(value);
  switch (check) {
    case 'address': return !addressOk(v);
    case 'addressList': return !parts(v).every(addressOk);
    case 'port': return !parts(v).every(portOk);
    case 'singlePort': return !singlePortOk(v);
    case 'mac': return !macOk(v);
    case 'dialNumber': return !!v.trim() && !/^\d{1,20}$/.test(v.trim());
    case 'callerIdNumber': return !!v.trim() && !/^[\d*#+]{1,20}$/.test(v.trim());
    case 'callFrom': return !!v.trim() && !/^[0-9A-Za-z*#]{1,20}$/.test(v.trim());
    case 'callTo': return !!v.trim() && !/^[0-9A-Za-z*#+]{1,40}$/.test(v.trim());
    // A PIN is sent exactly as typed (trimFormText leaves secrets alone), so it is checked untrimmed.
    case 'pin': return v !== '' && !/^\d{4,10}$/.test(v);
    case 'hostAddress': return !!v.trim() && !ipOk(v.trim());
    case 'netmask': return !netmaskOk(v);
    case 'networkList': return !listEntries(v).every(networkOk);
  }
}
