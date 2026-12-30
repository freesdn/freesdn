// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the VPN page offers and says next (found while its docs page was written, 2026-12-23):
 *
 * - A tunnel whose keys were made is "provisioning" and only has to be enabled; the page offered Disable alone.
 * - Deleting a connection takes a WireGuard, OpenVPN or NetBird VPN down, and leaves a Tailscale node joined.
 * - An IPsec or OpenVPN template can be made, but no gateway takes such a tunnel from FreeSDN alone.
 * - An account limited to some sites read "No events in the last 24 hours" while there were some.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import VPNPage from '../VPNPage';

const oldAdapter = api.defaults.adapter;
let answers: Array<[RegExp, (data: never) => unknown]>;
let sent: Array<{ url: string; data: unknown }>;

beforeEach(() => {
  answers = [];
  sent = [];
  useSiteStore.setState({ selectedSiteId: null });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (String(config.method).toLowerCase() === 'post') sent.push({ url: String(config.url), data: JSON.parse(String(config.data ?? '{}')) });
    const response = (await demoAxiosAdapter(config)) as AxiosResponse;
    const hit = String(config.method).toLowerCase() === 'get' && answers.find(([path]) => path.test(String(config.url)));
    return hit ? { ...response, data: hit[1](response.data as never) } : response;
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: null });
});

const page = (tab: string) => renderWithProviders(<VPNPage />, { initialPath: `/vpn/${tab}`, routePath: '/vpn/:tab' });
const oneTunnel = (more: object) => answers.push([/\/vpn\/tunnels$/, (data: { tunnels: object[] }) => ({ ...data, total: 1, tunnels: [{ ...data.tunnels[0], error_message: null, ...more }] })]);

it.each([
  ['provisioning', null, true],
  ['pending', null, true],
  ['pending', "Not pushed yet: generate the tunnel's keys, then enable it.", false],
  ['error', 'refused', true],
])('a %s tunnel (%s) can be enabled: %s', async (status, error_message, can) => {
  oneTunnel({ status, error_message });
  page('tunnels');
  await screen.findByRole('button', { name: /^Tear down tunnel: / }, { timeout: 10_000 });
  expect(screen.queryByRole('button', { name: /^Disable: / })).toBeNull();
  const enable = screen.queryByRole('button', { name: /^Enable: / });
  if (!can) { expect(enable).toBeNull(); return; }
  await userEvent.setup().click(enable!);
  await waitFor(() => expect(sent[0]?.data).toEqual({ action: 'enable' }));
});

it.each([
  ['wireguard', /takes this VPN down first/, /stays connected to Tailscale/],
  ['tailscale', /stays connected to Tailscale/, /takes this VPN down first/],
])('deleting a %s connection says what happens to it', async (vpn_type, says, not) => {
  answers.push([/\/vpn\/connections\/?$/, (rows: object[]) => [{ ...rows[0], name: 'Office link', vpn_type, status: 'connected' }]]);
  const user = userEvent.setup();
  page('connections');
  await user.click(await screen.findByRole('button', { name: /Delete/ }, { timeout: 10_000 }));
  const dialog = await screen.findByRole('dialog');
  expect(dialog).toHaveTextContent(says);
  expect(dialog).not.toHaveTextContent(not);
});

it('says that an IPsec template makes no tunnel by itself', async () => {
  const user = userEvent.setup();
  page('tunnels');
  await user.click(await screen.findByRole('button', { name: /New template|Create template/ }, { timeout: 10_000 }));
  const dialog = await screen.findByRole('dialog');
  expect(within(dialog).queryByText(/only set up WireGuard/)).toBeNull();
  await user.click(within(dialog).getByRole('combobox', { name: 'VPN type' }));
  await user.click(await screen.findByRole('option', { name: 'IPsec' }));
  expect(within(dialog).getByText(/only set up WireGuard/)).toBeInTheDocument();
});

it('tells an account limited to some sites that events without a site are left out', async () => {
  useAuthStore.setState({ user: { ...makeUser(), site_access: { s1: 'read' } } });
  page('events');
  expect(await screen.findByText(/sees events of its own sites only/, undefined, { timeout: 10_000 })).toBeInTheDocument();
});
