// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/**
 * A VPN type code as its product name. Pages upper-cased or capitalised the code instead ("WIREGUARD", "Ipsec",
 * "Openvpn"). A code not listed here is shown as the API sent it.
 */
const VPN_TYPE_NAMES: Record<string, string> = {
  tailscale: 'Tailscale',
  wireguard: 'WireGuard',
  openvpn: 'OpenVPN',
  netbird: 'NetBird',
  ipsec: 'IPsec',
  zerotier: 'ZeroTier',
  l2tp: 'L2TP',
  pptp: 'PPTP',
  sstp: 'SSTP',
  gre: 'GRE',
  generic: 'Generic',
};

export function vpnTypeLabel(type: string | null | undefined): string {
  if (!type) return '';
  return VPN_TYPE_NAMES[type.toLowerCase()] ?? type;
}
