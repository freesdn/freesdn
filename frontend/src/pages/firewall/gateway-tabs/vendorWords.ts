// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Words a gateway sends as values, in the reader's language. Only words this list knows are translated: anything else is
 * the gateway's own and is shown as sent.
 */
const WORDS = {
  lease: ['active', 'expired', 'static'],
  severity: ['low', 'medium', 'high', 'critical'],
  alertAction: ['allowed', 'blocked'],
  mask: ['none', 'src-ip', 'dst-ip', 'src-ip6', 'dst-ip6'],
  match: ['any'],
} as const;

export function vendorWord(t: (key: string) => string, group: keyof typeof WORDS, value: unknown): string {
  const text = String(value ?? '').trim();
  const word = text.toLowerCase();
  return (WORDS[group] as readonly string[]).includes(word) ? t(`GatewayWords.${group}.${word}`) : text;
}

/** A service that carries a VPN: FreeSDN itself may reach the gateway through it. */
export function isVpnService(name: unknown): boolean {
  return /openvpn|wireguard|ipsec|strongswan|charon|tailscale|headscale|netbird|zerotier|openconnect|tinc|l2tp|pptp/i.test(String(name ?? ''));
}
