// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * DataTable hands a column's `cell` the row's data. These tabs used the
 * TanStack shape (`({ row }) => row.original`), so every IDS ruleset, IDS
 * rule, 1:1 NAT, proxy blacklist and shaper queue/rule table threw on its
 * first row. OPNsense also reports flags as "1"/"0" strings, where "0" is
 * truthy: a disabled rule read as on and the toggle could not pick a state.
 */
import { describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { GatewayIdsTab } from '../GatewayIdsTab';
import { GatewayNatTab } from '../GatewayNatTab';
import { GatewayServicesTab } from '../GatewayServicesTab';
import { GatewayShaperTab } from '../GatewayShaperTab';
import { renderWithProviders } from '@/test-utils';

const row = (text: string) => screen.getByText(text).closest('tr')!;

describe('gateway tables render their rows', () => {
  it('IDS rules: shows the device state and toggles to the opposite one', async () => {
    const onToggleRule = vi.fn();
    const user = userEvent.setup();
    renderWithProviders(
      <GatewayIdsTab
        idsStatusData={null}
        idsSettings={{}}
        idsAlerts={[]}
        idsAlertsLoading={false}
        idsRulesetsData={{ data: { rulesets: [{ name: 'emerging-scan.rules', enabled: '0' }] } }}
        idsRulesData={{
          data: {
            rules: [
              { sid: '2010935', msg: 'Disabled rule', enabled: '0' },
              { sid: '2010936', msg: 'Enabled rule', enabled: '1' },
              { sid: '2010937', msg: 'Unknown rule' },
            ],
          },
        }}
        idsRulesLoading={false}
        crowdsecData={null}
        crowdsecLoading={false}
        onControl={vi.fn()}
        onEditSettings={vi.fn()}
        onClearAlerts={vi.fn()}
        onToggleRule={onToggleRule}
      />,
    );
    expect(within(row('emerging-scan.rules')).getByText('No')).toBeInTheDocument();
    await user.click(within(row('Disabled rule')).getByRole('button'));
    await user.click(within(row('Enabled rule')).getByRole('button'));
    await user.click(within(row('Unknown rule')).getByRole('button'));
    expect(onToggleRule.mock.calls).toEqual([
      ['2010935', true],
      ['2010936', false],
      ['2010937', undefined],
    ]);
  });

  it('1:1 NAT rows render', () => {
    renderWithProviders(
      <GatewayNatTab
        natRules={[]}
        natLoading={false}
        portForwards={[]}
        portFwdLoading={false}
        oneToOneNatData={{ data: { onetoone_nat_rules: [{ enabled: '1', external: '198.51.100.7' }] } }}
        oneToOneNatLoading={false}
        onAddSourceNat={vi.fn()}
        onAddPortForward={vi.fn()}
        onEditPortForward={vi.fn()}
        onDeleteNatRule={vi.fn()}
        onDeletePortForward={vi.fn()}
      />,
    );
    expect(screen.getByText('198.51.100.7')).toBeInTheDocument();
  });

  it('proxy blacklist rows render', () => {
    renderWithProviders(
      <GatewayServicesTab
        vendorLabel="OPNsense"
        haproxyData={null}
        haproxyLoading={false}
        captivePortalData={null}
        captivePortalLoading={false}
        services={[]}
        servicesLoading={false}
        onServiceAction={vi.fn()}
        serviceActionPending={false}
        proxyData={null}
        proxyLoading={false}
        proxyBlacklistsData={{
          data: { proxy_blacklists: [{ enabled: '1', filename: 'ads', url: 'https://lists.example/ads' }] },
        }}
        proxyBlacklistsLoading={false}
      />,
    );
    expect(screen.getByText('https://lists.example/ads')).toBeInTheDocument();
  });

  it('shaper queues and rules render, delete by uuid, and read "0" as off', async () => {
    const onDeleteQueue = vi.fn();
    const onDeleteRule = vi.fn();
    const user = userEvent.setup();
    renderWithProviders(
      <GatewayShaperTab
        shaperPipes={[]}
        shaperLoading={false}
        shaperQueues={[{ uuid: 'q-1', description: 'Queue one', enabled: '0' }]}
        shaperRules={[{ uuid: 'r-1', description: 'Rule one', enabled: '1' }]}
        onAddPipe={vi.fn()}
        onDeletePipe={vi.fn()}
        onAddQueue={vi.fn()}
        onDeleteQueue={onDeleteQueue}
        onAddRule={vi.fn()}
        onDeleteRule={onDeleteRule}
      />,
    );
    const queue = row('Queue one');
    const rule = row('Rule one');
    expect(within(queue).getByText('No')).toBeInTheDocument();
    expect(within(rule).getByText('Yes')).toBeInTheDocument();
    await user.click(within(queue).getByRole('button'));
    await user.click(within(rule).getByRole('button'));
    expect(onDeleteQueue.mock.calls[0][1]).toBe('q-1');
    expect(onDeleteRule.mock.calls[0][1]).toBe('r-1');
  });
});
