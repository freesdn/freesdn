// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Which actions a gateway's adapter can carry out, so the page offers only those. The OPNsense / pfSense page offered
 * every OPNsense action on pfSense too. pfSense's adapter (backend app/adapters/pfsense/adapter.py) has no source
 * NAT, traffic shaper, IDS, IPsec apply, firmware check, config download, ARP flush, traceroute or DNS lookup; the call fell through to the base
 * adapter's NOT_SUPPORTED and the operator learned it from an error toast after the click. Checked against the
 * adapter's methods 2026-12-07; a vendor not listed here keeps every action.
 */
export type GatewayAction =
  | 'sourceNat'
  | 'shaper'
  | 'ids'
  | 'ipsecApply'
  | 'firmwareCheck'
  | 'configDownload'
  | 'flushArp'
  | 'traceroute'
  | 'dnsLookup';

const UNSUPPORTED: Record<string, ReadonlySet<GatewayAction>> = {
  pfsense: new Set<GatewayAction>([
    'sourceNat', 'shaper', 'ids', 'ipsecApply', 'firmwareCheck', 'configDownload', 'flushArp', 'traceroute', 'dnsLookup',
  ]),
};

export function gatewayCan(vendor: string | null | undefined, action: GatewayAction): boolean {
  return !UNSUPPORTED[String(vendor ?? '').toLowerCase()]?.has(action);
}

/** `handler` when the gateway can do `action`, else undefined (the tab then leaves the button out). */
export function ifGatewayCan<T>(vendor: string | null | undefined, action: GatewayAction, handler: T): T | undefined {
  return gatewayCan(vendor, action) ? handler : undefined;
}
