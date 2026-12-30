// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The demo showed a DHCP range, an address and a description that differed: the server compares none of them. */
import { expect, it } from 'vitest';
import { canonicalVlans, driftEvents } from '../gatewayOrchFixtures';

// drift_service.py: what a check makes of a VLAN and of its DHCP scope.
const MADE = ['vlan resource_missing critical', 'vlan resource_modified critical', 'dhcp_scope resource_missing warning', 'dhcp_scope resource_added warning'];

it('shows only drift that the server makes', () => {
  for (const e of driftEvents) {
    expect(MADE).toContain(`${e.resource_type} ${e.drift_type} ${e.severity}`);
    if (e.resource_type === 'vlan' && e.drift_type === 'resource_modified') expect(e.actual_value).toMatchObject({ disabled: true });
  }
});

it('is about a VLAN of the same site, and says "DHCP left on" only where DHCP is off', () => {
  for (const e of driftEvents) {
    const vlan = canonicalVlans.find((v) => v.id === e.resource_id);
    expect(vlan?.site_id).toBe(e.site_id);
    if (e.resource_type === 'dhcp_scope') expect(vlan?.dhcp_enabled).toBe(e.drift_type === 'resource_missing');
  }
});
