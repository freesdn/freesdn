// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A pfSense rule is deleted by its `tracker`. pfSense REST API v2's `id` is
 * the rule's list position, which shifts as rules change, so sending it could
 * delete a different rule; a rule without a tracker gets no delete button.
 */
import { describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { GatewayRulesTab } from '../GatewayRulesTab';
import { gatewayRuleVendorId } from '../gatewayRuleId';
import { renderWithProviders } from '@/test-utils';

describe('gatewayRuleVendorId', () => {
  it("names a MikroTik row by RouterOS's .id", () => {
    expect(gatewayRuleVendorId('mikrotik', { '.id': '*1A', chain: 'forward' })).toBe('*1A');
  });
  it('uses the tracker for pfSense and never the list position', () => {
    expect(gatewayRuleVendorId('pfsense', { id: 3, tracker: 1700000123 })).toBe('1700000123');
    expect(gatewayRuleVendorId('pfsense', { id: 0, tracker: 0 })).toBe('0');
    expect(gatewayRuleVendorId('pfsense', { id: 3, tracker: ' 42 ' })).toBe('42');
    expect(gatewayRuleVendorId('pfsense', { id: 3 })).toBeNull();
    expect(gatewayRuleVendorId('pfsense', { id: 3, tracker: null })).toBeNull();
    expect(gatewayRuleVendorId('pfsense', { id: 3, tracker: -1 })).toBeNull();
    expect(gatewayRuleVendorId('pfsense', { id: 3, tracker: 1.5 })).toBeNull();
    expect(gatewayRuleVendorId('pfsense', { id: 3, tracker: 'abc' })).toBeNull();
    expect(gatewayRuleVendorId('pfsense', { uuid: 'u-1', tracking_id: 't-1' })).toBeNull();
  });

  it('sends the rule_ref of a pfSense rule whose tracker another rule shares', () => {
    const ref = 'pfref.eyJ0cmFja2VyIjoxNzAwMDAwMTIzfQ';
    expect(gatewayRuleVendorId('pfsense', { id: 3, tracker: 1700000123, rule_ref: ref })).toBe(ref);
    // Anything that is not a reference the backend made falls back to the tracker.
    expect(gatewayRuleVendorId('pfsense', { tracker: 7, rule_ref: '../7' })).toBe('7');
    expect(gatewayRuleVendorId('pfsense', { tracker: 7, rule_ref: 3 })).toBe('7');
    expect(gatewayRuleVendorId('opnsense', { uuid: 'u-1', rule_ref: ref })).toBe('u-1');
  });

  it('keeps the native id for other vendors', () => {
    expect(gatewayRuleVendorId('opnsense', { uuid: 'u-1', id: 5 })).toBe('u-1');
    expect(gatewayRuleVendorId('mikrotik', { id: '*1A' })).toBe('*1A');
    expect(gatewayRuleVendorId('openwrt', { tracking_id: 't-9' })).toBe('t-9');
    expect(gatewayRuleVendorId(undefined, { id: 7 })).toBe('7');
    expect(gatewayRuleVendorId('opnsense', {})).toBeNull();
    expect(gatewayRuleVendorId('opnsense', null)).toBeNull();
  });

  it('gives an OPNsense automatic rule no id', () => {
    const automatic = { uuid: '3345e04986bd5750d23b77cbbb21271f', raw: { is_automatic: true } };
    expect(gatewayRuleVendorId('opnsense', automatic)).toBeNull();
    expect(gatewayRuleVendorId('opnsense', { uuid: 'u-1', raw: { is_automatic: false } })).toBe('u-1');
  });
});

describe('GatewayRulesTab', () => {
  const pfRules = [
    { id: 0, tracker: 1700000101, type: 'pass', interface: ['lan'], descr: 'Allow LAN', disabled: false },
    { id: 1, type: 'block', interface: ['wan'], descr: 'No tracker', disabled: true },
  ];

  it('deletes a pfSense rule by tracker and offers no delete without one', async () => {
    const onDeleteRule = vi.fn();
    const user = userEvent.setup();
    renderWithProviders(
      <GatewayRulesTab
        rules={pfRules}
        rulesLoading={false}
        vendor="pfsense"
        vendorLabel="pfSense"
        onAddRule={vi.fn()}
        onDeleteRule={onDeleteRule}
      />,
    );
    const tracked = screen.getByText('Allow LAN').closest('tr')!;
    const untracked = screen.getByText('No tracker').closest('tr')!;
    expect(within(untracked).queryAllByRole('button')).toHaveLength(0);
    expect(within(tracked).getByText('pass')).toBeInTheDocument();
    await user.click(within(tracked).getByRole('button'));
    expect(onDeleteRule).toHaveBeenCalledOnce();
    expect(onDeleteRule.mock.calls[0][1]).toBe('1700000101');
  });

  it('keeps the OPNsense uuid', async () => {
    const onDeleteRule = vi.fn();
    const user = userEvent.setup();
    renderWithProviders(
      <GatewayRulesTab
        rules={[{ uuid: 'rule-uuid', id: 4, action: 'pass', description: 'OPN rule' }]}
        rulesLoading={false}
        vendor="opnsense"
        vendorLabel="OPNsense"
        onAddRule={vi.fn()}
        onDeleteRule={onDeleteRule}
      />,
    );
    const row = screen.getByText('OPN rule').closest('tr')!;
    await user.click(within(row).getByRole('button'));
    expect(onDeleteRule.mock.calls[0][1]).toBe('rule-uuid');
  });

  it('shows the OPNsense order as the firewall lists it and says where a new rule goes', () => {
    // As OPNsense 26.7 answers: automatic rules first (no sequence), then by sequence.
    renderWithProviders(
      <GatewayRulesTab
        rules={[
          { uuid: '3345e04986bd5750d23b77cbbb21271f', action: 'pass', description: 'anti-lockout rule', raw: { is_automatic: true } },
          { uuid: 'ffa7d8a2-afc7-44bc-9272-a628c52a1155', sequence: 1, action: 'pass', description: 'Default allow LAN' },
          { uuid: '663db1bc-6cce-415a-9a72-8d55c26e14de', sequence: 111, action: 'pass', description: 'allow 443' },
        ]}
        rulesLoading={false}
        vendor="opnsense"
        vendorLabel="OPNsense"
        onAddRule={vi.fn()}
        onDeleteRule={vi.fn()}
      />,
    );
    expect(screen.getByRole('columnheader', { name: 'Order' })).toBeInTheDocument();
    // The automatic rule (OPNsense checks it first) sits in its own closed group under the table (19c76e563).
    const rows = screen.getAllByRole('row').slice(1);
    expect(rows.map((r) => within(r).getAllByRole('cell')[0].textContent)).toEqual(['1', '111']);
    expect(within(rows[0]).getAllByRole('button')).toHaveLength(1);
    expect(screen.getByRole('button', { name: /Automatic rules \(1\)/ })).toHaveAttribute('aria-expanded', 'false');
    expect(screen.getByText(/a new rule without an order goes after them/)).toBeInTheDocument();
  });

  it('shows no order for vendors whose rules carry none', () => {
    renderWithProviders(
      <GatewayRulesTab
        rules={pfRules}
        rulesLoading={false}
        vendor="pfsense"
        vendorLabel="pfSense"
        onAddRule={vi.fn()}
        onDeleteRule={vi.fn()}
      />,
    );
    expect(screen.queryByRole('columnheader', { name: 'Order' })).toBeNull();
  });
});

it('writes an IPv6 address and its port so that the two can be told apart', () => {
  renderWithProviders(
    <GatewayRulesTab
      rules={[{ uuid: 'u-1', action: 'pass', source_net: 'any', destination_net: '2001:db8::5', destination_port: '443', description: 'Web v6' }]}
      rulesLoading={false} vendor="opnsense" vendorLabel="OPNsense" onAddRule={vi.fn()} onDeleteRule={vi.fn()}
    />,
  );
  // It read "2001:db8::5:443", which is another address.
  expect(screen.getByText('[2001:db8::5]:443')).toBeInTheDocument();
});
