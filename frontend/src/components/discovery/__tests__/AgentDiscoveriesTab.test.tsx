// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, it, expect, vi, beforeEach, type Mock } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils/render';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';
import { AgentDiscoveriesTab } from '../AgentDiscoveriesTab';

vi.mock('@/lib/api/discovery', () => ({
  discoveryApi: {
    listDiscoveredHosts: vi.fn(),
    bulkAdoptDevices: vi.fn(),
    adoptDevice: vi.fn(),
  },
}));

import { discoveryApi } from '@/lib/api/discovery';

const SITE_ID = 'site-1';

describe('AgentDiscoveriesTab', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders empty state for no hosts', async () => {
    (discoveryApi.listDiscoveredHosts as Mock).mockResolvedValue({ data: [] });
    renderWithProviders(<AgentDiscoveriesTab siteId={SITE_ID} />);
    expect(
      await screen.findByText(/No discovered hosts yet/i),
    ).toBeInTheDocument();
  });

  it('counts nothing when the hosts could not be read', async () => {
    (discoveryApi.listDiscoveredHosts as Mock).mockRejectedValue(new Error('boom'));
    renderWithProviders(<AgentDiscoveriesTab siteId={SITE_ID} />);
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.queryByText('0')).not.toBeInTheDocument();
  });

  it('names a vendor as everywhere else, not by its code', async () => {
    (discoveryApi.listDiscoveredHosts as Mock).mockResolvedValue({
      data: [{ id: 'h1', site_id: SITE_ID, organization_id: 'org-1', ip_address: '192.0.2.150', vendor: 'mikrotik', status: 'new', last_seen_at: '2026-12-27T08:00:00Z' }],
    });
    renderWithProviders(<AgentDiscoveriesTab siteId={SITE_ID} />);
    expect(await screen.findByText('MikroTik')).toBeInTheDocument();
    expect(screen.queryByText('mikrotik')).not.toBeInTheDocument();
  });

  it('renders host rows with status badges', async () => {
    (discoveryApi.listDiscoveredHosts as Mock).mockResolvedValue({
      data: [
        {
          id: 'h1',
          site_id: SITE_ID,
          organization_id: 'org-1',
          ip_address: '192.168.1.150',
          mac_address: 'aa:bb:cc:dd:ee:01',
          hostname: 'switch-01',
          vendor: 'NETGEAR',
          device_type: 'switch',
          discovered_via: ['arp', 'ping'],
          open_ports: [],
          services: {},
          mdns_services: [],
          ssdp_info: null,
          http_title: null,
          http_server: null,
          lldp_chassis_id: null,
          lldp_port_id: null,
          lldp_system_name: null,
          lldp_capabilities: null,
          likely_device_types: [],
          recommended_driver: null,
          is_adopted: false,
          adopted_device_id: null,
          ignored: false,
          first_seen: new Date().toISOString(),
          last_seen: new Date().toISOString(),
          discovered_by_agent_id: null,
        },
      ],
    });

    renderWithProviders(<AgentDiscoveriesTab siteId={SITE_ID} />);
    expect(await screen.findByText('192.168.1.150')).toBeInTheDocument();
    expect(screen.getByText('switch-01')).toBeInTheDocument();
    expect(screen.getByText('NETGEAR')).toBeInTheDocument();
    // discovered_via badges
    expect(screen.getByText('arp')).toBeInTheDocument();
    expect(screen.getByText('ping')).toBeInTheDocument();
  });

  it('filters by IP via the search input', async () => {
    const user = userEvent.setup();
    (discoveryApi.listDiscoveredHosts as Mock).mockResolvedValue({
      data: [
        {
          id: 'h1',
          site_id: SITE_ID,
          organization_id: 'org-1',
          ip_address: '192.168.1.150',
          mac_address: null,
          hostname: null,
          vendor: null,
          device_type: null,
          discovered_via: [],
          open_ports: [],
          services: {},
          mdns_services: [],
          ssdp_info: null,
          http_title: null,
          http_server: null,
          lldp_chassis_id: null,
          lldp_port_id: null,
          lldp_system_name: null,
          lldp_capabilities: null,
          likely_device_types: [],
          recommended_driver: null,
          is_adopted: false,
          adopted_device_id: null,
          ignored: false,
          first_seen: null,
          last_seen: null,
          discovered_by_agent_id: null,
        },
        {
          id: 'h2',
          site_id: SITE_ID,
          organization_id: 'org-1',
          ip_address: '10.0.0.1',
          mac_address: null,
          hostname: null,
          vendor: null,
          device_type: null,
          discovered_via: [],
          open_ports: [],
          services: {},
          mdns_services: [],
          ssdp_info: null,
          http_title: null,
          http_server: null,
          lldp_chassis_id: null,
          lldp_port_id: null,
          lldp_system_name: null,
          lldp_capabilities: null,
          likely_device_types: [],
          recommended_driver: null,
          is_adopted: false,
          adopted_device_id: null,
          ignored: false,
          first_seen: null,
          last_seen: null,
          discovered_by_agent_id: null,
        },
      ],
    });

    renderWithProviders(<AgentDiscoveriesTab siteId={SITE_ID} />);
    expect(await screen.findByText('192.168.1.150')).toBeInTheDocument();
    expect(screen.getByText('10.0.0.1')).toBeInTheDocument();

    await user.type(
      screen.getByPlaceholderText(/Filter by IP, MAC/i),
      '192.168',
    );

    // The 10.0.0.1 row should disappear
    await waitFor(() => {
      expect(screen.queryByText('10.0.0.1')).not.toBeInTheDocument();
    });
    expect(screen.getByText('192.168.1.150')).toBeInTheDocument();

    // Nothing matches: the list is not empty, so it must not invite a first scan.
    await user.type(screen.getByPlaceholderText(/Filter by IP, MAC/i), '.99');
    expect(await screen.findByText('No results found')).toBeInTheDocument();
    expect(screen.queryByText(/No discovered hosts yet/)).not.toBeInTheDocument();
  }, 15_000);
});

it('counts and adopts only the ticked hosts the filter leaves showing', async () => {
  const user = userEvent.setup();
  (discoveryApi.bulkAdoptDevices as Mock).mockResolvedValue({ data: { succeeded: 1, failed: 0, results: [] } });
  (discoveryApi.listDiscoveredHosts as Mock).mockResolvedValue({
    data: ['192.0.2.10', '198.51.100.20'].map((ip, n) => ({ id: `h${n}`, site_id: SITE_ID, ip_address: ip, discovered_via: [], is_adopted: false })),
  });
  const { queryClient } = renderWithProviders(<AgentDiscoveriesTab siteId={SITE_ID} />);
  queryClient.setQueryDefaults(['devices'], { gcTime: Infinity });
  queryClient.setQueryData(['devices', { siteId: null }], {}); // the devices page, read before
  await user.click(await screen.findByRole('checkbox', { name: /192\.0\.2\.10/ }));
  await user.click(screen.getByRole('checkbox', { name: /198\.51\.100\.20/ }));
  expect(screen.getByRole('button', { name: 'Adopt (2)' })).toBeEnabled();
  await user.type(screen.getByPlaceholderText(/Filter by IP, MAC/i), '198.51');
  await user.click(await screen.findByRole('button', { name: 'Adopt (1)' }));
  await waitFor(() => expect(discoveryApi.bulkAdoptDevices).toHaveBeenCalledTimes(1));
  expect((discoveryApi.bulkAdoptDevices as Mock).mock.calls[0][0].map((d: { ip_address: string }) => d.ip_address)).toEqual(['198.51.100.20']);
  await waitFor(() => expect(queryClient.getQueryState(['devices', { siteId: null }])?.isInvalidated).toBe(true));
}, 15_000);

it('does not tick a host that is a device already: the server never adopts it in bulk', async () => {
  const user = userEvent.setup();
  (discoveryApi.bulkAdoptDevices as Mock).mockClear();
  (discoveryApi.bulkAdoptDevices as Mock).mockResolvedValue({ data: { total: 2, succeeded: 2, failed: 0, results: [] } });
  const known = (kind: string) => ({ kind, name: 'Front desk', detail: kind, ref_type: kind, ref_id: 'k-1' });
  (discoveryApi.listDiscoveredHosts as Mock).mockResolvedValue({
    data: [undefined, known('device'), known('controller')].map((known_as, n) => ({ id: `h${n}`, site_id: SITE_ID, ip_address: `192.0.2.${n + 10}`, discovered_via: [], is_adopted: false, known_as })),
  });
  renderWithProviders(<AgentDiscoveriesTab siteId={SITE_ID} />);
  await user.click(await screen.findByRole('checkbox', { name: 'Select all adoptable' }));
  expect(screen.queryByRole('checkbox', { name: /192\.0\.2\.11/ })).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Adopt (2)' }));
  await waitFor(() => expect(discoveryApi.bulkAdoptDevices).toHaveBeenCalledTimes(1));
  expect((discoveryApi.bulkAdoptDevices as Mock).mock.calls[0][0].map((d: { ip_address: string }) => d.ip_address)).toEqual(['192.0.2.10', '192.0.2.12']);
}, 15_000);

it('does not offer adopting to an account that may only scan', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['discovery:run', 'agent:read'] }) });
  (discoveryApi.listDiscoveredHosts as Mock).mockResolvedValue({
    data: [{ id: 'h1', site_id: SITE_ID, ip_address: '192.168.1.150', discovered_via: [], is_adopted: false, discovered_by_agent_id: 'a1' }],
  });
  try {
    renderWithProviders(<AgentDiscoveriesTab siteId={SITE_ID} />);
    expect(await screen.findByText('192.168.1.150')).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: /192\.168\.1\.150/ })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Adopt selected' })).toBeDisabled();
    expect(screen.getByRole('button', { name: /^Deep probe this host: / })).toBeDisabled();
    expect(screen.getByText('Your access lets you see what a scan finds here, but not adopt it.')).toBeInTheDocument();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});

describe('a found host that is a device already', () => {
  const host = {
    id: 'h1', site_id: SITE_ID, ip_address: '192.0.2.10', mac_address: '02:00:00:00:00:10', hostname: null, vendor: null,
    is_adopted: false, discovered_by_agent_id: null,
    known_as: { kind: 'device', name: 'Front desk printer', detail: 'printer', ref_type: 'device', ref_id: 'd-1' },
  };
  const open = (permissions: string[], known: object = {}) => {
    useAuthStore.setState({ user: makeUser({ is_org_admin: false, role: 'custom', permissions }) });
    (discoveryApi.listDiscoveredHosts as Mock).mockResolvedValue({ data: [{ ...host, known_as: { ...host.known_as, ...known } }] });
    renderWithProviders(<AgentDiscoveriesTab siteId={SITE_ID} />);
  };

  it('links it after a question', async () => {
    const user = userEvent.setup();
    (discoveryApi.adoptDevice as Mock).mockResolvedValue({ data: {} });
    open(['discovery:write', 'device:update']);
    await user.click(await screen.findByRole('button', { name: 'This host is Front desk printer…' }));
    await user.click(await screen.findByRole('button', { name: 'Yes, same device' }));
    await waitFor(() => expect(discoveryApi.adoptDevice).toHaveBeenCalledWith(
      expect.objectContaining({ device_id: 'd-1', mac_address: '02:00:00:00:00:10', ip_address: '192.0.2.10' }),
    ));
  });

  it('asks whether the device moved when its own MAC address is seen at another address', async () => {
    const user = userEvent.setup();
    (discoveryApi.adoptDevice as Mock).mockClear();
    (discoveryApi.adoptDevice as Mock).mockResolvedValue({ data: {} });
    open(['discovery:write', 'device:update'], { ip_address: '192.0.2.99' });
    expect(await screen.findByText('Same MAC address as Front desk printer, which has the address 192.0.2.99')).toBeInTheDocument();
    expect(screen.queryByText('Known · printer')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'This host is Front desk printer…' }));
    expect(await screen.findByText(/changes from 192\.0\.2\.99 to 192\.0\.2\.10/)).toBeInTheDocument();
    expect(discoveryApi.adoptDevice).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Yes, same device' }));
    await waitFor(() => expect(discoveryApi.adoptDevice).toHaveBeenCalledWith(
      expect.objectContaining({ device_id: 'd-1', site_id: SITE_ID, ip_address: '192.0.2.10', mac_address: '02:00:00:00:00:10' }),
    ));
  });

  it('is a plain known host at the address the device has', async () => {
    open(['discovery:write', 'device:update'], { ip_address: '192.0.2.10' });
    expect(await screen.findByText('Known · printer')).toBeInTheDocument();
    expect(screen.queryByText(/Same MAC address as/)).not.toBeInTheDocument();
  });

  it('offers nothing without device:update', async () => {
    open(['discovery:write']);
    expect(await screen.findByText('Known · printer')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /This host is/ })).not.toBeInTheDocument();
  });
});

const found = (id: string, ip: string, over: Record<string, unknown> = {}) => ({
  id, site_id: SITE_ID, ip_address: ip, mac_address: null, hostname: null, vendor: null, device_type: null,
  discovered_via: [], is_adopted: false, adopted_device_id: null, discovered_by_agent_id: null, ...over,
});

it('says why hosts were not adopted', async () => {
  const why = 'This host may be Lobby switch at a new address';
  (discoveryApi.listDiscoveredHosts as Mock).mockResolvedValue({ data: [found('h1', '192.0.2.10'), found('h2', '192.0.2.11'), found('h3', '192.0.2.12')] });
  (discoveryApi.bulkAdoptDevices as Mock).mockResolvedValue({ data: { total: 3, succeeded: 1, failed: 2, results: [
    { ip_address: '192.0.2.10', status: 'adopted' },
    { ip_address: '192.0.2.11', status: 'failed', error: why },
    { ip_address: '192.0.2.12', status: 'failed', error: why },
  ] } });
  const user = userEvent.setup();
  renderWithProviders(<AgentDiscoveriesTab siteId={SITE_ID} />);
  await user.click(await screen.findByRole('checkbox', { name: 'Select all adoptable' }));
  await user.click(screen.getByRole('button', { name: /^Adopt/ }));
  expect(await screen.findByText(new RegExp(`192\\.0\\.2\\.11, 192\\.0\\.2\\.12: ${why}`))).toBeInTheDocument();
});

it('finds a host by its MAC address in any spelling, with a space too many', async () => {
  (discoveryApi.listDiscoveredHosts as Mock).mockResolvedValue({ data: [found('h1', '192.0.2.10', { mac_address: '02:00:00:aa:bb:cc' }), found('h2', '192.0.2.11')] });
  const user = userEvent.setup();
  renderWithProviders(<AgentDiscoveriesTab siteId={SITE_ID} />);
  await screen.findByText('192.0.2.11');
  await user.type(screen.getByRole('textbox'), '02-00-00-AA-BB-CC ');
  await waitFor(() => expect(screen.queryByText('192.0.2.11')).not.toBeInTheDocument());
  expect(screen.getByText('192.0.2.10')).toBeInTheDocument();
});
