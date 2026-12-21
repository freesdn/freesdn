// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * OPNsense 26.x adds the rules it makes itself to every rule list (26 of 30 rows on the lab box) and the port
 * forward list adds its anti-lockout rules. The page showed them as ordinary rules, and Edit or Delete on one failed
 * with a bare "ValueError". The backend now marks each row `automatic` / `editable` and refuses such a write
 * (19c76e563). Automatic rules sit in a closed group under the table, an old-rules-page rule is read only, and
 * none of them offers Edit or Delete.
 */
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { GatewayRulesTab } from '../GatewayRulesTab';
import { GatewayNatTab, type GatewayNatTabProps } from '../GatewayNatTab';
import { gatewayRuleVendorId } from '../gatewayRuleId';

vi.mock('react-i18next', () => ({
  useTranslation: () => ({ t: (key: string, o?: Record<string, unknown>) => (o && 'count' in o ? `${key} ${o.count}` : key) }),
}));
vi.mock('../useGatewayNotSupported', () => ({
  useGatewayNotSupported: () => () => undefined,
  useGatewayReadNotice: () => () => undefined,
  useGatewayTableEmpty: () => () => <p>none</p>,
}));

const own = { uuid: '2b7c1f40-9d3a-4a11-b0e4-51c8a1d7e001', sequence: 1, action: 'pass', description: 'Web in', enabled: '1', automatic: false, editable: true };
const legacy = { uuid: '5d0c3a1e8f2b4c6d9e7a1b3c5d7e9f02', action: 'pass', description: 'Old page rule', enabled: '1', automatic: false, editable: false };
const auto = { uuid: '4f1a2b3c4d5e6f708192a3b4c5d6e7f1', action: 'block', description: 'Default deny / state violation rule', enabled: '1', automatic: true, editable: false };
const row = (text: string) => within(screen.getByText(text).closest('tr')!);

describe('OPNsense rules it makes itself', () => {
  it('gives no write id to an automatic or non-editable rule', () => {
    expect(gatewayRuleVendorId('opnsense', own)).toBe(own.uuid);
    expect(gatewayRuleVendorId('opnsense', legacy)).toBeNull();
    expect(gatewayRuleVendorId('opnsense', auto)).toBeNull();
    expect(gatewayRuleVendorId('opnsense', { uuid: 'x', raw: { is_automatic: true } })).toBeNull();
  });

  it('groups automatic rules under the table, closed, and marks the old-page rule read only', async () => {
    const onEditRule = vi.fn();
    render(
      <GatewayRulesTab rules={[own, legacy, auto]} rulesLoading={false} vendor="opnsense" vendorLabel="OPNsense"
        onAddRule={vi.fn()} onEditRule={onEditRule} onDeleteRule={vi.fn()} />,
    );
    expect(row('Web in').getByRole('button', { name: /editNamed/ })).toBeInTheDocument();
    expect(row('Old page rule').queryByRole('button')).toBeNull();
    expect(row('Old page rule').getByText('GatewayRulesTab.readOnly')).toBeInTheDocument();

    expect(screen.queryByText('Default deny / state violation rule')).toBeNull();
    const toggle = screen.getByRole('button', { name: /GatewayRulesTab.automaticGroup 1/ });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await userEvent.setup().click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(row('Default deny / state violation rule').queryByRole('button')).toBeNull();
  });

  it('leaves other vendors as they were', () => {
    render(
      <GatewayRulesTab rules={[{ ...auto, tracker: 17 }]} rulesLoading={false} vendor="pfsense" vendorLabel="pfSense"
        onAddRule={vi.fn()} onDeleteRule={vi.fn()} />,
    );
    expect(screen.getByText('Default deny / state violation rule')).toBeInTheDocument();
    expect(screen.queryByText(/automaticGroup/)).toBeNull();
  });

  it('an anti-lockout port forward says it is automatic and offers no edit', () => {
    render(
      <GatewayNatTab
        {...({ natRules: [], natLoading: false, portFwdLoading: false, oneToOneNatData: undefined, oneToOneNatLoading: false,
          onAddPortForward: vi.fn(), onEditPortForward: vi.fn(), onDeletePortForward: vi.fn() } as unknown as GatewayNatTabProps)}
        portForwards={[
          { uuid: 'lockout_0', interface: 'lan', protocol: 'tcp', dst_port: '443', target_ip: '10.10.0.1', target_port: '443', description: 'Anti-Lockout Rule', enabled: true, automatic: true, editable: false },
          { uuid: 'b74e1c09-5d2a-4f83-9a11-6e0c73d8ff42', interface: 'wan', protocol: 'tcp', dst_port: '443', target_ip: '10.10.20.15', target_port: '443', description: 'DMZ web', enabled: true, automatic: false, editable: true },
        ]}
      />,
    );
    expect(row('Anti-Lockout Rule').getByText('GatewayNatTab.automatic')).toBeInTheDocument();
    expect(row('Anti-Lockout Rule').queryByRole('button')).toBeNull();
    expect(row('DMZ web').getAllByRole('button').length).toBe(2);
  });
});
