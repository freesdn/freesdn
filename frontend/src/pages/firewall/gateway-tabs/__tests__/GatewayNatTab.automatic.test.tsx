// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * OPNsense 26.7 lists its automatic NAT rows among the others (seen on the lab
 * box): the anti-lockout port forwards and the automatic source NAT rules. The
 * API cannot change them, so they get no edit or delete button.
 */
import { describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';

import { GatewayNatTab } from '../GatewayNatTab';
import { isAutomaticGatewayRow } from '../gatewayRuleId';
import { renderWithProviders } from '@/test-utils';

const row = (text: string) => screen.getByText(text).closest('tr')!;

describe('OPNsense automatic NAT rows', () => {
  it('knows an automatic row by its own flag or its raw row', () => {
    expect(isAutomaticGatewayRow({ uuid: 'automatic_wan', is_automatic: true })).toBe(true);
    expect(isAutomaticGatewayRow({ uuid: 'lockout_0', raw: { is_automatic: true } })).toBe(true);
    expect(isAutomaticGatewayRow({ uuid: 'u-1', raw: { is_automatic: false } })).toBe(false);
    expect(isAutomaticGatewayRow(null)).toBe(false);
  });

  it('offers no edit or delete for them, and both for the others', () => {
    renderWithProviders(
      <GatewayNatTab
        natRules={[
          { uuid: 'automatic_wan', description: 'Auto created rule', is_automatic: true },
          { uuid: 'd9b5fd8d-7829-4ad1-86c6-406f9d1690c2', description: 'Lab source NAT', source: '10.251.1.250/32' },
        ]}
        natLoading={false}
        portForwards={[
          { uuid: 'lockout_0', description: 'Anti-Lockout Rule', destination_port: '22', raw: { is_automatic: true } },
          { uuid: '50147f57-fd09-4d84-b8ad-3dbf9c3ad1f3', description: 'Lab forward', destination_port: '8443', raw: {} },
        ]}
        portFwdLoading={false}
        oneToOneNatData={null}
        oneToOneNatLoading={false}
        onAddSourceNat={vi.fn()}
        onAddPortForward={vi.fn()}
        onEditPortForward={vi.fn()}
        onDeleteNatRule={vi.fn()}
        onDeletePortForward={vi.fn()}
      />,
    );
    expect(within(row('Auto created rule')).queryAllByRole('button')).toHaveLength(0);
    expect(within(row('Lab source NAT')).getAllByRole('button')).toHaveLength(1);
    expect(within(row('10.251.1.250/32')).getByText('Lab source NAT')).toBeInTheDocument();
    expect(within(row('Anti-Lockout Rule')).queryAllByRole('button')).toHaveLength(0);
    expect(within(row('Lab forward')).getAllByRole('button')).toHaveLength(2);
  });
});
