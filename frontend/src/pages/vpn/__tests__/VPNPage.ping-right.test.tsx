// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A ping goes to an address of the caller's choosing, so the server refuses it (403) to an account whose sites are
 * all read only, although the page itself opens with "vpn:read" (vpn.py, require_unsaved_probe). The button was
 * usable for that account and every press ended in "Operation failed".
 */
import { screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import type { SiteAccess } from '@/lib/siteAccess';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import VPNPage from '../VPNPage';

const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => { api.defaults.adapter = oldAdapter; useAuthStore.setState({ user: oldUser }); });

const signIn = (site_access: SiteAccess) => useAuthStore.setState({
  user: { id: 'u1', email: 'viewer@example.test', role: 'viewer', permissions: ['vpn:read'], site_access } as never,
});

const usablePings = async () =>
  (await screen.findAllByRole('button', { name: /^Ping: / })).filter((b) => !(b as HTMLButtonElement).disabled).length;

it.each(['tailscale', 'netbird'])('an account with only read sites cannot press Ping on the %s tab', async (tab) => {
  signIn({ 'site-1': 'read' });
  renderWithProviders(<VPNPage />, { initialPath: `/vpn/${tab}`, routePath: '/vpn/:tab' });
  expect(await usablePings()).toBe(0);
});

it.each([
  ['tailscale', null], ['netbird', null], ['tailscale', { 'site-1': 'write' }], ['netbird', { 'site-1': 'write' }],
] as [string, SiteAccess][])('on the %s tab an account the server lets ping can (sites: %j)', async (tab, access) => {
  signIn(access);
  renderWithProviders(<VPNPage />, { initialPath: `/vpn/${tab}`, routePath: '/vpn/:tab' });
  expect(await usablePings()).toBeGreaterThan(0);
});
