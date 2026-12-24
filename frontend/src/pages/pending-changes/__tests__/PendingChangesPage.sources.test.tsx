import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { onlineManager } from '@tanstack/react-query';

import PendingChangesPage from '../PendingChangesPage';
import { gatewayVpnApi } from '@/lib/api/gatewayVpn';
import { gatewayFirmwareApi } from '@/lib/api/gatewayFirmware';
import { gatewayProfilesApi } from '@/lib/api/gatewayProfiles';
import { gatewayFirewallApi } from '@/lib/api/gatewayFirewall';
import { gatewayWifiApi } from '@/lib/api/gatewayWifi';
import { gatewayBulkApi } from '@/lib/api/gatewayBulk';
import { gatewayHotspotApi } from '@/lib/api/gatewayHotspot';
import { gatewayRoutingApi } from '@/lib/api/gatewayRouting';
import { gatewaySwitchAdvancedApi } from '@/lib/api/gatewaySwitchAdvanced';
import { gatewaySystemApi } from '@/lib/api/gatewaySystem';
import { renderWithProviders } from '@/test-utils';

// Release gate 16: the page merged the sources that answered and dropped the rest
// silently, so with every source failing it showed "Inbox zero".

vi.mock('@/lib/api/controllers', () => ({
  controllersApi: { getAll: vi.fn().mockResolvedValue({ data: { items: [] } }) },
}));
vi.mock('@/lib/api/gatewayVpn', () => ({
  gatewayVpnApi: { listPendingChanges: vi.fn(), discardChange: vi.fn(), applyChange: vi.fn() },
}));
vi.mock('@/lib/api/gateway', () => ({ gatewayApi: { getAll: vi.fn().mockResolvedValue({ data: { items: [], total: 0 } }) } }));
vi.mock('@/lib/api/gatewayFirmware', () => ({
  gatewayFirmwareApi: { listPendingChanges: vi.fn() },
}));
vi.mock('@/lib/api/gatewayProfiles', () => ({ gatewayProfilesApi: { listPending: vi.fn() } }));
vi.mock('@/lib/api/gatewayFirewall', () => ({ gatewayFirewallApi: { listPending: vi.fn() } }));
vi.mock('@/lib/api/gatewayWifi', () => ({ gatewayWifiApi: { listPending: vi.fn() } }));
vi.mock('@/lib/api/gatewayBulk', () => ({ gatewayBulkApi: { listPending: vi.fn() } }));
vi.mock('@/lib/api/gatewayHotspot', () => ({ gatewayHotspotApi: { listPending: vi.fn() } }));
vi.mock('@/lib/api/gatewayRouting', () => ({ gatewayRoutingApi: { listPending: vi.fn() } }));
vi.mock('@/lib/api/gatewaySwitchAdvanced', () => ({ gatewaySwitchAdvancedApi: { listPending: vi.fn() } }));
vi.mock('@/lib/api/gatewaySystem', () => ({ gatewaySystemApi: { listPending: vi.fn() } }));

const sources = [
  vi.mocked(gatewayVpnApi.listPendingChanges),
  vi.mocked(gatewayFirmwareApi.listPendingChanges),
  vi.mocked(gatewayProfilesApi.listPending),
  vi.mocked(gatewayFirewallApi.listPending),
  vi.mocked(gatewayWifiApi.listPending),
  vi.mocked(gatewayBulkApi.listPending),
  vi.mocked(gatewayHotspotApi.listPending),
  vi.mocked(gatewayRoutingApi.listPending),
  vi.mocked(gatewaySwitchAdvancedApi.listPending),
  // Asked twice: the controller's own settings (system.*) and the site's SNMP and syslog (monitoring.*).
  vi.mocked(gatewaySystemApi.listPending),
];
const serverError = () => Object.assign(new Error('boom'), { response: { status: 502 } });
const forbidden = () => Object.assign(new Error('no'), { response: { status: 403 } });
const change = (id: string) =>
  ({
    data: [
      {
        id,
        status: 'pending',
        feature: 'vpn.site_to_site',
        operation: 'create',
        created_at: '2026-12-15T08:00:00Z',
        payload: {},
      },
    ],
  }) as never;

function open() {
  return renderWithProviders(<PendingChangesPage />, {
    initialPath: '/gateway/pending?controller=c1&site=s1',
  });
}

describe('PendingChangesPage when its sources fail', () => {
  beforeEach(() => {
    for (const source of sources) source.mockReset();
  });

  it('shows the error state, not an empty inbox, when every source fails', async () => {
    for (const source of sources) source.mockRejectedValue(serverError());
    open();

    expect(await screen.findByText('Failed to load pending changes')).toBeInTheDocument();
    expect(screen.queryByText('Inbox zero')).not.toBeInTheDocument();
  });

  it('says the list may be incomplete when some sources fail', async () => {
    sources[0].mockRejectedValue(serverError());
    sources[1].mockRejectedValue(serverError());
    for (const source of sources.slice(2)) source.mockResolvedValue({ data: [] } as never);
    open();

    expect(await screen.findByRole('alert')).toHaveTextContent(
      '2 of 11 change sources could not be read',
    );
    expect(screen.getByText('No changes in the sources that could be read')).toBeInTheDocument();
    expect(screen.queryByText('Inbox zero')).not.toBeInTheDocument();
  });

  it('claims an empty inbox only when every source answered', async () => {
    for (const source of sources) source.mockResolvedValue({ data: [] } as never);
    open();

    expect(await screen.findByText('Inbox zero')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('does not warn about a source the caller may not read, nor claim an empty inbox', async () => {
    for (const source of sources) source.mockResolvedValue({ data: [] } as never);
    sources[3].mockRejectedValue(forbidden());
    open();

    expect(
      await screen.findByText('No changes in the sources that could be read'),
    ).toBeInTheDocument();
    expect(screen.queryByText('Inbox zero')).not.toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('counts a failure but not a 403 when both happen', async () => {
    for (const source of sources) source.mockResolvedValue({ data: [] } as never);
    sources[1].mockRejectedValue(forbidden());
    sources[2].mockRejectedValue(serverError());
    open();

    expect(await screen.findByRole('alert')).toHaveTextContent(
      '1 of 11 change sources could not be read',
    );
    expect(screen.queryByText('Inbox zero')).not.toBeInTheDocument();
  });

  it('keeps the rows that loaded, then fails whole, then recovers', async () => {
    const user = userEvent.setup();
    sources[0].mockResolvedValue(change('c-1'));
    sources[1].mockRejectedValue(serverError());
    for (const source of sources.slice(2)) source.mockResolvedValue({ data: [] } as never);
    open();

    expect(await screen.findByRole('alert')).toHaveTextContent('1 of 11');
    expect(screen.getByText('1 change')).toBeInTheDocument();
    expect(screen.getAllByRole('row')).toHaveLength(2);

    for (const source of sources) source.mockRejectedValue(serverError());
    await user.click(screen.getByRole('button', { name: /refresh/i }));
    expect(await screen.findByText('Failed to load pending changes')).toBeInTheDocument();
    expect(screen.queryByText(/change sources could not be read/)).not.toBeInTheDocument();
    expect(screen.queryByText('1 change')).not.toBeInTheDocument();

    for (const source of sources) source.mockResolvedValue({ data: [] } as never);
    await user.click(screen.getByRole('button', { name: /refresh/i }));
    expect(await screen.findByText('Inbox zero')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByText('0 changes')).toBeInTheDocument();
  });

  describe('offline before the first answer', () => {
    afterEach(() => {
      act(() => onlineManager.setOnline(true));
    });

    it('claims nothing while the query waits for the network', async () => {
      for (const source of sources) source.mockResolvedValue({ data: [] } as never);
      onlineManager.setOnline(false);
      open();

      expect(
        await screen.findByText('Offline: pending changes load once the connection is back'),
      ).toBeInTheDocument();
      expect(screen.queryByText('Inbox zero')).not.toBeInTheDocument();
      expect(screen.queryByText('0 changes')).not.toBeInTheDocument();
    });
  });
});

describe('PendingChangesPage with a source the caller may not read', () => {
  beforeEach(() => {
    for (const source of sources) source.mockReset();
  });

  // The listed changes used to read as the whole queue while a 403 source was dropped without a word.
  it('says a source is not shown next to the changes that are', async () => {
    for (const source of sources) source.mockResolvedValue({ data: [] } as never);
    sources[0].mockResolvedValue(change('c-1'));
    sources[3].mockRejectedValue(forbidden());
    open();

    expect(await screen.findByText('1 change')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('1 of 11 change sources is not shown: your role may not read it.');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('says nothing about it when every source answered', async () => {
    sources[0].mockResolvedValue(change('c-1'));
    for (const source of sources.slice(1)) source.mockResolvedValue({ data: [] } as never);
    open();

    expect(await screen.findByText('1 change')).toBeInTheDocument();
    expect(screen.queryByText(/is not shown|are not shown/)).toBeNull();
  });
});

describe('PendingChangesPage with a controller and no site', () => {
  beforeEach(() => {
    for (const source of sources) source.mockReset();
  });
  const openNoSite = () => renderWithProviders(<PendingChangesPage />, { initialPath: '/gateway/pending?controller=c1' });
  const ownChange = { ...(change('sys-1') as unknown as { data: object[] }).data[0], feature: 'system.smtp', operation: 'update', site_id: null };

  it("lists the controller's own changes, and says that a site's are missing", async () => {
    vi.mocked(gatewaySystemApi.listPending).mockResolvedValue({ data: [ownChange, { ...ownChange, id: 'x', feature: 'site.x', site_id: 's9' }] } as never);
    openNoSite();
    expect(await screen.findByText('system.smtp')).toBeInTheDocument();
    expect(screen.queryByText('site.x')).not.toBeInTheDocument();
    expect(screen.getByText(/No site is picked/)).toBeInTheDocument();
    expect(gatewayVpnApi.listPendingChanges).not.toHaveBeenCalled();
  });

  it.each([['none waiting', () => Promise.resolve({ data: [] })], ['a list closed to this role', () => Promise.reject(forbidden())]])(
    'asks for a site, and claims no empty queue: %s', async (_name, answer) => {
      vi.mocked(gatewaySystemApi.listPending).mockImplementation(answer as never);
      openNoSite();
      expect(await screen.findByText(/a site where one is asked for/)).toBeInTheDocument();
      expect(screen.queryByText('Inbox zero')).not.toBeInTheDocument();
    });
});
