// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A failed distribution step shows its whole reason, and a step that worked says so.
 *
 * On OPNsense the reason is the list of steps to take there before FreeSDN can use a
 * VLAN as a routed network; the page cut it after 150 pixels with the rest on hover.
 */
import { expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { DistributionSteps } from '../DistributionSteps';
import { renderWithProviders } from '@/test-utils';

const REFUSAL =
  "OPNsense's API cannot give an interface an address, so FreeSDN cannot make VLAN 3998 a " +
  'routed network with gateway 198.18.98.1/24. Nothing was changed. In OPNsense: assign vlan01 ' +
  '(Interfaces > Assignments); enable the new interface with the static address 198.18.98.1/24. ' +
  'Then distribute again: FreeSDN finds the interface and carries on.';

it('shows a failed step’s whole reason as text, not only on hover', () => {
  renderWithProviders(
    <DistributionSteps
      actionLabel={(a) => `label:${a}`}
      steps={[
        { tier: 0, device_id: 'gw-1', action: 'verify_reachable', status: 'success', duration_ms: 0 },
        { tier: 1, device_id: 'gw-1', action: 'create_vlan_interface', status: 'failed', duration_ms: 812, error: REFUSAL },
      ]}
    />,
  );
  const reason = screen.getByText(REFUSAL);
  expect(reason.tagName).toBe('P');
  expect(reason.className).not.toMatch(/truncate/);
  expect(screen.getByText('label:create_vlan_interface')).toBeInTheDocument();
  expect(screen.getByText('Failed')).toBeInTheDocument();
});

it('names a step that worked instead of showing its raw status', () => {
  renderWithProviders(
    <DistributionSteps
      actionLabel={(a) => a}
      steps={[{ tier: 2, device_id: 'gw-1', action: 'create_dhcp_scope', status: 'success', duration_ms: 40 }]}
    />,
  );
  expect(screen.getByText('Completed')).toBeInTheDocument();
  expect(screen.queryByText('success')).not.toBeInTheDocument();
});

// 28fde7cc1: a create step says whether it made the thing; a removal step what it undoes, or why it was kept.
it('says what a step created, what it found already there, and what a rollback kept and why', () => {
  renderWithProviders(
    <DistributionSteps
      actionLabel={(a) => `label:${a}`}
      steps={[
        { tier: 1, device_id: 'gw-1', action: 'create_vlan_interface', status: 'success', created: true },
        { tier: 3, device_id: 'sw-1', action: 'create_vlan', status: 'success', already_existed: true },
        { tier: 1, device_id: 'gw-1', action: 'delete_vlan_interface', status: 'success', undoes: 'create_vlan_interface' },
        { tier: 5, action: 'verify_all', status: 'success' },
        // As the lab removal sends it: last, after verify_all, under the original create step's name and tier.
        { tier: 2, device_id: 'gw-1', action: 'create_alias', status: 'kept', reason: 'it was there before this distribution' },
      ]}
    />,
  );
  // The kept row sits in its own group after the steps, not among them out of order.
  const group = screen.getByText('Left in place').closest('section') as HTMLElement;
  expect(group).toContainElement(screen.getByText('label:create_alias'));
  expect(group).not.toContainElement(screen.getByText('label:verify_all'));
  expect(screen.getByText('Created by this distribution.')).toBeInTheDocument();
  expect(screen.getByText('Already there; left as it was.')).toBeInTheDocument();
  expect(screen.getByText('Undoes: label:create_vlan_interface')).toBeInTheDocument();
  expect(screen.getByText('Kept')).toBeInTheDocument();
  expect(screen.getByText('It was there before this distribution')).toBeInTheDocument();
  expect(screen.getByText('label:verify_all')).toBeInTheDocument();
});

// A step the gateway saved but did not load is done, yet not running until the next reload (security review,
// Medium). It showed a plain "Completed"; now its notes show, and a retry's carried notes say where they came from.
it('shows what a step saved but did not load, and the notes a retry carried', () => {
  renderWithProviders(
    <DistributionSteps
      actionLabel={(a) => a}
      steps={[
        {
          tier: 1, device_id: 'gw-1', action: 'create_vlan', status: 'success', duration_ms: 90, created: true,
          not_loaded: ['network reload refused', 'from the run this retries: firewall reload refused'],
        },
        { tier: 2, device_id: 'gw-1', action: 'create_dhcp_scope', status: 'success', duration_ms: 40 },
      ]}
    />,
  );
  expect(screen.getByText('Saved on the gateway but not loaded: it is not running until the gateway reloads.')).toBeInTheDocument();
  expect(screen.getByText('network reload refused')).toBeInTheDocument();
  expect(screen.getByText('From the run this retries: firewall reload refused')).toBeInTheDocument();
  expect(screen.getAllByText(/not loaded/)).toHaveLength(1);
});
