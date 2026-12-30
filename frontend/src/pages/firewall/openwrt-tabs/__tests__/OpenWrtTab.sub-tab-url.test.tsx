// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The OpenWrt page's sub-tab (DHCP leases, firewall, routes, ...) was component state until 2026-12-08: a reload,
 * Back or a shared link always opened Overview, while the MikroTik and pfSense tabs keep their place in the address.
 * It lives in `?sub=` now.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useLocation } from 'react-router-dom';
import { renderWithProviders } from '@/test-utils';
import { OpenWrtTab } from '../OpenWrtTab';

const api = vi.hoisted(() => ({ leases: vi.fn(), rules: vi.fn() }));

vi.mock('@/lib/api/openwrt', () => {
  const methods: Record<string, unknown> = {
    getDeviceInfo: vi.fn(async () => ({ data: { info: { hostname: 'edge.example.test' } } })),
    listDhcpLeases: api.leases,
    listFirewallRules: api.rules,
  };
  return {
    openwrtApi: new Proxy(methods, {
      get: (target, name) => (name in target ? target[name as string] : vi.fn(async () => ({ data: { items: [] } }))),
    }),
  };
});

const ID = '5d0c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';

function Address() {
  const location = useLocation();
  return <output data-testid="address">{location.search}</output>;
}

beforeEach(() => {
  api.leases.mockReset().mockResolvedValue({ data: { items: [] } });
  api.rules.mockReset().mockResolvedValue({ data: { items: [] } });
});

it('opens the sub-tab the address names', async () => {
  renderWithProviders(<OpenWrtTab controllerId={ID} />, { initialPath: `/firewall/gateways/${ID}/openwrt?sub=dhcp` });
  await waitFor(() => expect(api.leases).toHaveBeenCalled());
  expect(screen.getByRole('tab', { name: /DHCP leases/ })).toHaveAttribute('aria-selected', 'true');
});

it('a sub-tab click is kept in the address', async () => {
  const user = userEvent.setup();
  renderWithProviders(
    <>
      <OpenWrtTab controllerId={ID} />
      <Address />
    </>,
    { initialPath: `/firewall/gateways/${ID}/openwrt` },
  );
  await user.click(await screen.findByRole('tab', { name: /^Firewall$/ }));
  await waitFor(() => expect(api.rules).toHaveBeenCalled());
  expect(screen.getByTestId('address')).toHaveTextContent('?sub=firewall');
});

it('is one tab bar: arrow keys move along it, and Refresh stands beside it', async () => {
  const user = userEvent.setup();
  renderWithProviders(<OpenWrtTab controllerId={ID} />, { initialPath: `/firewall/gateways/${ID}/openwrt` });
  const bar = await screen.findByRole('tablist');
  expect(within(bar).queryByRole('button', { name: 'Refresh' })).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Refresh' })).toBeInTheDocument();
  within(bar).getByRole('tab', { selected: true }).focus();
  await user.keyboard('{ArrowRight}');
  await waitFor(() => expect(within(bar).getAllByRole('tab')[1]).toHaveAttribute('aria-selected', 'true'));
  expect(screen.getByRole('tabpanel')).toHaveAccessibleName(/Interfaces/);
  for (const tab of within(bar).getAllByRole('tab')) expect(document.getElementById(tab.getAttribute('aria-controls')!)).not.toBeNull();
});
