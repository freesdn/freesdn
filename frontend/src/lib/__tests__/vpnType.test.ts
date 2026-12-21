// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { vpnTypeLabel } from '../vpnType';

describe('vpnTypeLabel', () => {
  it('names each VPN type as its product writes it', () => {
    expect(vpnTypeLabel('wireguard')).toBe('WireGuard');
    expect(vpnTypeLabel('IPSEC')).toBe('IPsec');
    expect(vpnTypeLabel('openvpn')).toBe('OpenVPN');
    expect(vpnTypeLabel('l2tp')).toBe('L2TP');
  });

  it('shows an unlisted code as sent, and nothing for none', () => {
    expect(vpnTypeLabel('site-to-site')).toBe('site-to-site');
    expect(vpnTypeLabel(null)).toBe('');
  });
});
