// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * OPNsense 26.x returns the rulesets it offers (abf3165b0): 68 on the lab box, none enabled, each with a download
 * time (empty until fetched) and a documentation link. The card listed them as "installed", hid itself when the
 * read failed, and showed neither field. Enabled rule sets now come first, the description counts them, and a
 * failed read keeps the card with its notice.
 */
import { render, screen, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { GatewayIdsTab, type GatewayIdsTabProps } from '../GatewayIdsTab';

vi.mock('react-i18next', () => ({
  useTranslation: () => ({ t: (key: string, o?: Record<string, unknown>) => (o && 'count' in o ? `${key} ${o.enabled}/${o.count}` : key) }),
}));
const reads = vi.hoisted(() => ({ failed: new Set<string>(), unsupported: new Set<string>() }));
vi.mock('../useGatewayNotSupported', () => ({
  useGatewayNotSupported: () => (r: string) => (reads.unsupported.has(r) ? <p>not supported {r}</p> : undefined),
  useGatewayReadNotice: () => (r: string) => (reads.failed.has(r) || reads.unsupported.has(r) ? <p>read notice {r}</p> : undefined),
  useGatewayTableEmpty: () => () => <p>none</p>,
}));

const props = {
  idsStatusData: null, idsSettings: {}, idsAlerts: [], idsAlertsLoading: false, idsRulesData: undefined,
  idsRulesLoading: false, crowdsecData: null, crowdsecLoading: false,
} as unknown as GatewayIdsTabProps;

beforeEach(() => {
  reads.failed.clear();
  reads.unsupported.clear();
});

/** "IDS alerts (0)" stood over "Not supported on this gateway", over a failed read and while the alerts were read. */
describe('the number of IDS alerts', () => {
  const unread = 'GatewayIdsTab.alerts.titleUnread';
  it.each([
    ['the read failed', () => { reads.failed.add('ids-alerts'); }, {}],
    ['the gateway cannot read them', () => { reads.unsupported.add('ids-alerts'); }, {}],
    ['they are being read', () => {}, { idsAlertsLoading: true }],
  ])('is not named while %s', (_name, given, extra) => {
    given();
    render(<GatewayIdsTab {...props} {...extra} />);
    expect(screen.getByText(unread)).toBeInTheDocument();
    expect(screen.queryByText(/^GatewayIdsTab\.alerts\.title .*0$/)).toBeNull();
  });

  it('is 0 when the gateway answered with none', () => {
    render(<GatewayIdsTab {...props} />);
    expect(screen.getByText(/^GatewayIdsTab\.alerts\.title .*0$/)).toBeInTheDocument();
    expect(screen.queryByText(unread)).toBeNull();
  });
});

describe('IDS rulesets', () => {
  it('lists enabled rule sets first, with download time and documentation link', () => {
    render(
      <GatewayIdsTab
        {...props}
        idsRulesetsData={{ data: { rulesets: [
          { name: 'abuse.ch/sslblacklist.rules', description: 'SSL blacklist', enabled: false, downloaded: '', documentation_url: '' },
          { name: 'et/emerging-scan.rules', description: 'Scanning', enabled: true, downloaded: '2026/12/07 03:00', documentation_url: 'https://docs.example.com/scan' },
          { name: 'et/emerging-policy.rules', description: 'Policy', enabled: '0', downloaded: 'soon', documentation_url: 'javascript:alert(1)' },
        ] } }}
      />,
    );
    expect(screen.getByText('GatewayIdsTab.rulesets.summary 1/3')).toBeInTheDocument();
    const names = screen.getAllByText(/\.rules$/).map((n) => n.textContent);
    expect(names).toEqual(['et/emerging-scan.rules', 'abuse.ch/sslblacklist.rules', 'et/emerging-policy.rules']);

    const scan = within(screen.getByText('et/emerging-scan.rules').closest('tr')!);
    expect(scan.getByRole('link')).toHaveAttribute('href', 'https://docs.example.com/scan');
    expect(scan.getByRole('link')).toHaveAttribute('rel', 'noopener noreferrer');
    expect(scan.queryByText('GatewayIdsTab.rulesets.notDownloaded')).toBeNull();
    expect(scan.getByText(/2026/)).toBeInTheDocument();

    const off = within(screen.getByText('abuse.ch/sslblacklist.rules').closest('tr')!);
    expect(off.getByText('GatewayIdsTab.rulesets.notDownloaded')).toBeInTheDocument();
    const policy = within(screen.getByText('et/emerging-policy.rules').closest('tr')!);
    expect(policy.queryByRole('link')).toBeNull();
    expect(policy.getByText('soon')).toBeInTheDocument();
  });

  it('keeps the card with its notice when the read failed, and leaves it out when the gateway cannot read it', () => {
    reads.failed.add('ids-rulesets');
    const { unmount } = render(<GatewayIdsTab {...props} idsRulesetsData={undefined} />);
    expect(screen.getByText('GatewayIdsTab.rulesets.title')).toBeInTheDocument();
    expect(screen.getByText('read notice ids-rulesets')).toBeInTheDocument();
    unmount();

    reads.failed.clear();
    reads.unsupported.add('ids-rulesets');
    render(<GatewayIdsTab {...props} idsRulesetsData={undefined} />);
    expect(screen.queryByText('GatewayIdsTab.rulesets.title')).toBeNull();
  });

  it('shows an empty list as the firewall answered it', () => {
    render(<GatewayIdsTab {...props} idsRulesetsData={{ data: { rulesets: [] } }} />);
    expect(screen.getByText('GatewayIdsTab.rulesets.description')).toBeInTheDocument();
    expect(screen.getAllByText('none').length).toBeGreaterThan(0);
  });
});
