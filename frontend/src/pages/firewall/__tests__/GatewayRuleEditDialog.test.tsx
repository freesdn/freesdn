// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The gateway rules tab could push and delete a rule but not change one, so moving an OPNsense rule (the API takes
 * `sequence` on PUT) meant deleting and pushing it again. The rule dialog now edits: it opens on the rule as the
 * firewall has it, in any vendor's words, and the PUT names only what changed (every field optional since 62ce1d02);
 * an emptied address or port goes as null, which clears that match.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { FirewallRuleFormDialog } from '../GatewayResourceDialogs';
import { ruleEdits, ruleToForm } from '../gateway-tabs/gatewayRuleForm';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({ pushRule: vi.fn(), updateFirewallRule: vi.fn() }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});

const GW = '12345678-1234-4123-8123-123456789abc';
const close = vi.fn();
const OPN = {
  uuid: '2b7c1f40-9d3a-4a11-b0e4-51c8a1d7e002', sequence: 311, action: 'pass', direction: 'in', interface_name: 'wan',
  protocol: 'udp', source_net: 'any', destination_net: '203.0.113.10', destination_port: '51820',
  description: 'WireGuard remote access', enabled: '1', log: false,
};
const PFSENSE = {
  tracker: 1700000001, type: 'block', interface: ['lan', 'opt1'], protocol: 'tcp', source: '192.0.2.0/24',
  destination: 'any', destination_port: '22', descr: 'No SSH from guests', disabled: true, log: true,
};
const MIKROTIK = {
  '.id': '*2', chain: 'input', action: 'drop', protocol: 'tcp', 'src-address': '!10.20.99.0/24',
  'dst-port': '8728,8291,443', comment: 'Management only', disabled: 'false', log: 'true',
};

beforeEach(() => {
  api.pushRule.mockReset().mockResolvedValue({ data: {} });
  api.updateFirewallRule.mockReset().mockResolvedValue({ data: { success: true } });
  close.mockReset();
});

describe('ruleToForm', () => {
  it('reads an OPNsense row', () => {
    expect(ruleToForm(OPN)).toEqual({
      form: {
        action: 'allow', protocol: 'udp', source_address: '', source_port: '', dest_address: '203.0.113.10',
        dest_port: '51820', interface: 'wan', description: 'WireGuard remote access', enabled: true, log: false,
      },
      sequence: '311',
    });
  });

  it('reads a pfSense REST API v2 row', () => {
    expect(ruleToForm(PFSENSE).form).toEqual({
      action: 'block', protocol: 'tcp', source_address: '192.0.2.0/24', source_port: '', dest_address: '',
      dest_port: '22', interface: 'lan,opt1', description: 'No SSH from guests', enabled: false, log: true,
    });
  });

  it('reads a MikroTik row', () => {
    expect(ruleToForm(MIKROTIK).form).toMatchObject({
      action: 'block', source_address: '!10.20.99.0/24', dest_port: '8728,8291,443', description: 'Management only',
      enabled: true, log: true,
    });
  });
});

describe('ruleEdits', () => {
  it('is null when nothing changed, and sends only a changed field', () => {
    const before = ruleToForm(OPN);
    expect(ruleEdits(before, { ...before.form }, before.sequence, true)).toBeNull();
    expect(ruleEdits(before, { ...before.form, dest_port: ' 51821 ' }, before.sequence, true))
      .toEqual({ dest_port: '51821' });
  });

  it('sends an emptied address or port as null (clears the match) and an emptied description as an empty string', () => {
    const before = ruleToForm(PFSENSE);
    expect(ruleEdits(before, { ...before.form, dest_port: '', source_address: '' }, '', false))
      .toEqual({ dest_port: null, source_address: null });
    expect(ruleEdits(before, { ...before.form, description: '' }, '', false)).toEqual({ description: '' });
  });

  it('sends a changed action', () => {
    const before = ruleToForm(OPN);
    expect(ruleEdits(before, { ...before.form, action: 'block' }, before.sequence, true)).toEqual({ action: 'block' });
  });

  it('sends a new order only for OPNsense, and never an emptied one', () => {
    const before = ruleToForm(OPN);
    expect(ruleEdits(before, before.form, '1', true)).toEqual({ sequence: 1 });
    expect(ruleEdits(before, before.form, '', true)).toBeNull();
    expect(ruleEdits(before, before.form, '1', false)).toBeNull();
  });
});

describe('FirewallRuleFormDialog editing a rule', () => {
  const open = (rule: object, vendor: string, vid: string) =>
    renderWithProviders(<FirewallRuleFormDialog open onOpenChange={close} gatewayId={GW} vendor={vendor} rule={rule} vendorRuleId={vid} />);

  it('opens on the rule as the firewall has it and saves nothing until something changes', () => {
    open(OPN, 'opnsense', OPN.uuid);
    expect(screen.getByRole('dialog', { name: 'Edit firewall rule' })).toBeTruthy();
    expect((screen.getByRole('textbox', { name: 'Destination' }) as HTMLInputElement).value).toBe('203.0.113.10');
    expect((screen.getByRole('spinbutton', { name: 'Order' }) as HTMLInputElement).value).toBe('311');
    expect((screen.getByRole('button', { name: 'Update' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('moves an OPNsense rule: PUT by its uuid with the new order only', async () => {
    open(OPN, 'opnsense', OPN.uuid);
    fireEvent.change(screen.getByRole('spinbutton', { name: 'Order' }), { target: { value: '1' } });
    fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(api.updateFirewallRule).toHaveBeenCalledTimes(1));
    // D5: the rule as the list returned it travels as `opened`, the same object, untouched.
    expect(api.updateFirewallRule).toHaveBeenCalledWith(GW, OPN.uuid, { sequence: 1, opened: OPN }, false);
    expect(vi.mocked(api.updateFirewallRule).mock.calls[0][2].opened).toBe(OPN);
    expect(api.pushRule).not.toHaveBeenCalled();
  });

  it('enables a disabled pfSense rule by its tracker and offers no order field', async () => {
    open(PFSENSE, 'pfsense', '1700000001');
    expect(screen.queryByRole('spinbutton', { name: 'Order' })).toBeNull();
    const enabled = screen.getByRole('switch', { name: 'Enabled' });
    expect(enabled.getAttribute('aria-checked')).toBe('false');
    fireEvent.click(enabled);
    fireEvent.change(screen.getByRole('textbox', { name: 'Description' }), { target: { value: 'No SSH from guest VLAN' } });
    fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(api.updateFirewallRule).toHaveBeenCalledTimes(1));
    expect(api.updateFirewallRule).toHaveBeenCalledWith(GW, '1700000001', {
      enabled: true, description: 'No SSH from guest VLAN', opened: PFSENSE,
    }, false);
  });
});
