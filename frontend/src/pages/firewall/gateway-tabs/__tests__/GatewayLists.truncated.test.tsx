// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The gateway's rule and IDS reads stop at a limit. The coming server says so (`truncated`) and gives the box's own
 * number (`total` for rules, `count` for IDS). The page used to print the number read as if it were all, or guessed
 * "first 1000" from the length alone, also for a box that holds exactly 1000.
 */
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { GatewayIdsTab, type GatewayIdsTabProps } from '../GatewayIdsTab';
import { GatewayRulesTab } from '../GatewayRulesTab';

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, o?: Record<string, unknown>) =>
      o && 'shown' in o ? `${key} ${o.shown}/${o.total}` : o && 'count' in o ? `${key} ${o.count}` : key,
  }),
}));
vi.mock('../useGatewayNotSupported', () => ({
  useGatewayNotSupported: () => () => undefined,
  useGatewayReadNotice: () => () => undefined,
  useGatewayTableEmpty: () => () => <p>none</p>,
}));

const ids = {
  idsStatusData: null, idsSettings: {}, idsAlerts: [], idsAlertsLoading: false, idsRulesetsData: undefined,
  idsRulesData: undefined, idsRulesLoading: false, crowdsecData: null, crowdsecLoading: false,
} as unknown as GatewayIdsTabProps;
const alerts = (n: number) => Array.from({ length: n }, (_, i) => ({ timestamp: '2026-12-21T10:00:00Z', alert_msg: `a${i}` }));
const rules = (n: number) => Array.from({ length: n }, (_, i) => ({ sid: String(i), msg: `r${i}`, enabled: true }));
const fw = (props: { total?: number; rulesLoading?: boolean }) => (
  <GatewayRulesTab rules={[{ tracker: 1, action: 'pass' }, { tracker: 2, action: 'block' }]} rulesLoading={false}
    vendor="pfsense" vendorLabel="pfSense" onAddRule={vi.fn()} onDeleteRule={vi.fn()} {...props} />
);

describe('a gateway list that was read in part', () => {
  it('says how many firewall rules the gateway holds, and nothing when all were read', () => {
    const { rerender } = render(fw({ total: 12 }));
    expect(screen.getByRole('note')).toHaveTextContent('ListCapNote.partial 2/12');
    rerender(fw({ total: 2 }));
    expect(screen.queryByRole('note')).toBeNull();
    rerender(fw({}));
    expect(screen.queryByRole('note')).toBeNull();
    rerender(fw({ total: 12, rulesLoading: true }));
    expect(screen.queryByRole('note')).toBeNull();
  });

  it('uses the server\'s own count of IDS alerts and rules', () => {
    render(
      <GatewayIdsTab {...ids} idsAlerts={alerts(3)} idsAlertsCount={900} idsAlertsTruncated
        idsRulesData={{ data: { rules: rules(2), count: 4000, truncated: true } }} />,
    );
    expect(screen.getByText('GatewayIdsTab.alerts.titleFirst 3')).toBeInTheDocument();
    expect(screen.getByText('GatewayIdsTab.rules.titleFirst 2')).toBeInTheDocument();
    expect(screen.getAllByRole('note').map((n) => n.textContent)).toEqual([
      'ListCapNote.partial 3/900', 'ListCapNote.partial 2/4,000',
    ]);
    expect(screen.queryByText('GatewayIdsTab.rules.descriptionFirst')).toBeNull();
  });

  it('believes the server when a full page is all there is, and guesses only without its answer', () => {
    const { rerender } = render(<GatewayIdsTab {...ids} idsAlerts={alerts(500)} idsAlertsCount={500} idsAlertsTruncated={false} />);
    expect(screen.getByText('GatewayIdsTab.alerts.title 500')).toBeInTheDocument();
    rerender(<GatewayIdsTab {...ids} idsAlerts={alerts(500)} />);
    expect(screen.getByText('GatewayIdsTab.alerts.titleFirst 500')).toBeInTheDocument();
    expect(screen.getByText('GatewayIdsTab.alerts.descriptionFirst')).toBeInTheDocument();
  });
});
