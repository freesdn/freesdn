// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { gatewayCan, ifGatewayCan } from '../gatewayWrites';

describe('gateway actions per vendor', () => {
  it('leaves out what the pfSense adapter has no method for', () => {
    for (const action of ['sourceNat', 'shaper', 'ids', 'ipsecApply', 'firmwareCheck', 'configDownload'] as const) {
      expect(gatewayCan('pfsense', action)).toBe(false);
      expect(gatewayCan('opnsense', action)).toBe(true);
    }
    expect(gatewayCan('pfSense', 'shaper')).toBe(false);
  });

  it('keeps every action for a vendor it does not list', () => {
    expect(gatewayCan(undefined, 'ids')).toBe(true);
    const handler = () => {};
    expect(ifGatewayCan('opnsense', 'ids', handler)).toBe(handler);
    expect(ifGatewayCan('pfsense', 'ids', handler)).toBeUndefined();
  });
});
