// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo VPN connections carry in extra_data only what the API writes there: the status sync's tunnel_reason
 * (only while the tunnel is not connected) and down_alert_at. A made-up `error` key sat on the failed WireGuard
 * tunnel, read by nothing, so the connection card's "Tunnel error" line never showed in the demo.
 */
import { describe, expect, it } from 'vitest';
import { vpnConnections } from '../vpnFixtures';

describe('demo VPN connections', () => {
  it('use only the extra_data keys the API writes', () => {
    for (const c of vpnConnections) {
      for (const key of Object.keys(c.extra_data ?? {})) expect(['tunnel_reason', 'down_alert_at']).toContain(key);
    }
  });

  it('give a reason only on a WireGuard or OpenVPN tunnel that is not connected, and show one', () => {
    const withReason = vpnConnections.filter((c) => typeof c.extra_data?.tunnel_reason === 'string');
    expect(withReason.length).toBeGreaterThan(0);
    for (const c of withReason) {
      expect(c.status).not.toBe('connected');
      expect(['wireguard', 'openvpn']).toContain(c.vpn_type);
    }
  });
});
