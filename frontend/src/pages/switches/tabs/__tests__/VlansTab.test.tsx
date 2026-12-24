// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** UniFi's port data says nothing of VLANs. The server answered 0 for that, and sends null since 891e80e7c. */
import { screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { VlansTab } from '../VlansTab';

const vlan = (vlan_id: number, untagged_ports: number | null, tagged_ports: number | null) =>
  ({ id: `v${vlan_id}`, vlan_id, name: `Net ${vlan_id}`, untagged_ports, tagged_ports });

it('says how many ports carry a VLAN, or that nobody says it', () => {
  renderWithProviders(
    <VlansTab ports={[]} switchVlans={[vlan(10, 3, 0), vlan(20, 4, null), vlan(30, null, null)] as never} vlanAssignPending={false} onApply={vi.fn()} />,
  );
  expect(screen.getByText('3 untagged, 0 tagged')).toBeInTheDocument();
  expect(screen.getByText('4 untagged')).toBeInTheDocument();
  expect(screen.getByText('The controller does not say which ports')).toBeInTheDocument();
});
