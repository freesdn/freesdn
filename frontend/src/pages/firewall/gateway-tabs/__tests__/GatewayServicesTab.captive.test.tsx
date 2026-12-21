// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The captive portal card said "zones and active sessions" but listed only zones, though the API has read OPNsense's
 * session list all along. It now lists who is signed in, under the zones, each with its zone as that table names
 * it. A failed read says so (the session list is not yet proven on a live OPNsense). A zone timeout left unset
 * read "-m"; it reads "-".
 */
import { render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { GatewayServicesTab, type GatewayServicesTabProps } from '../GatewayServicesTab';

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
const reads = vi.hoisted(() => ({ failed: new Set<string>(), unsupported: new Set<string>() }));
vi.mock('../useGatewayNotSupported', () => ({
  useGatewayNotSupported: () => (r: string) => (reads.unsupported.has(r) ? <p>not supported {r}</p> : undefined),
  useGatewayReadNotice: () => (r: string) => (reads.failed.has(r) ? <p>read failed {r}</p> : undefined),
  useGatewayTableEmpty: () => () => <p>none</p>,
}));

vi.mock('../GatewayLiveReadNotice', () => ({
  GatewayLiveReadNotice: ({ read, onRetry }: { read?: string; onRetry?: () => void }) => <button onClick={onRetry}>unavailable {read}</button>,
}));

const zone = { zoneid: '0', interfaces: 'opt2', auth_servers: 'Local Database', idle_timeout: '30', hard_timeout: '', concurrent_logins: false, enabled: true, description: 'Guest WiFi' };
const props = {
  vendorLabel: 'OPNsense', haproxyData: undefined, haproxyLoading: false,
  captivePortalData: { data: { captive_portal_zones: [zone] } }, captivePortalLoading: false,
  services: [], servicesLoading: false, onServiceAction: vi.fn(), serviceActionPending: false,
  proxyData: undefined, proxyLoading: false, proxyBlacklistsData: undefined, proxyBlacklistsLoading: false,
} as GatewayServicesTabProps;
const row = (text: string) => within(screen.getByText(text).closest('tr')!);

describe('captive portal sessions', () => {
  it('lists who is signed in, by zone name, with their traffic', () => {
    render(
      <GatewayServicesTab
        {...props}
        captiveSessionsData={{ data: { captive_portal_sessions: [
          { session_id: 'a', username: 'visitor-0412', ip_address: '10.20.30.41', mac_address: '02:00:00:3c:00:41', zone: '0', start_time: 1796616600, bytes_in: 2048, bytes_out: '' },
          { session_id: 'b', username: '', ip_address: '10.20.30.57', mac_address: '02:00:00:3c:00:57', zone: '0', start_time: '', bytes_in: '', bytes_out: '' },
        ] } }}
      />,
    );
    expect(screen.getByText('GatewayServicesTab.captivePortal.sessionsTitle')).toBeInTheDocument();
    expect(row('visitor-0412').getByText('10.20.30.41')).toBeInTheDocument();
    expect(row('visitor-0412').getAllByText('0')).toHaveLength(1); // the zone, as the zones table names it
    expect(row('visitor-0412').getByText('2 KB')).toBeInTheDocument();
    const unnamed = row('10.20.30.57');
    expect(unnamed.getByText('GatewayServicesTab.captivePortal.anonymous')).toBeInTheDocument();
    expect(unnamed.getAllByText('-')).toHaveLength(3);
  });

  it('says so when no one is signed in, and shows an unset timeout as "-"', () => {
    render(<GatewayServicesTab {...props} captiveSessionsData={{ data: { captive_portal_sessions: [] } }} />);
    expect(screen.getByText('GatewayServicesTab.captivePortal.sessionsEmpty')).toBeInTheDocument();
    const zoneRow = row('opt2');
    expect(zoneRow.getByText('30m')).toBeInTheDocument();
    expect(zoneRow.queryByText('-m')).not.toBeInTheDocument();
  });
});

describe('a failed session read', () => {
  it('says the read failed, never that no one is signed in, and offers a retry', () => {
    const onRetry = vi.fn();
    render(<GatewayServicesTab {...props} captiveSessionsError onRetryCaptiveSessions={onRetry} />);
    expect(screen.queryByText('GatewayServicesTab.captivePortal.sessionsEmpty')).not.toBeInTheDocument();
    screen.getByRole('button', { name: 'unavailable captive-portal-sessions' }).click();
    expect(onRetry).toHaveBeenCalledTimes(1);
  });
});

describe('a failed zone read', () => {
  const none = { ...props, captivePortalData: { data: { captive_portal_zones: [] } } };
  it('shows the card with the read notice, not nothing', () => {
    reads.failed.add('captive-portal');
    render(<GatewayServicesTab {...none} />);
    expect(screen.getByText('GatewayServicesTab.captivePortal.title')).toBeInTheDocument();
    expect(screen.getByText('read failed captive-portal')).toBeInTheDocument();
    reads.failed.clear();
  });

  it('shows no card on a gateway without a portal, or with no zone', () => {
    reads.unsupported.add('captive-portal');
    const { unmount } = render(<GatewayServicesTab {...none} />);
    expect(screen.queryByText('GatewayServicesTab.captivePortal.title')).not.toBeInTheDocument();
    unmount();
    reads.unsupported.clear();
    render(<GatewayServicesTab {...none} />);
    expect(screen.queryByText('GatewayServicesTab.captivePortal.title')).not.toBeInTheDocument();
  });
});
