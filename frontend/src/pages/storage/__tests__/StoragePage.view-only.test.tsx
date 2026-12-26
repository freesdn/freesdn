// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Adding a TrueNAS asks for controller:create: without it the button was usable and ended in a 403. */
import { screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { expectDisabled, signInAs, VIEW_ONLY_NOTE } from '@/pages/voip/__tests__/viewOnly';
import StoragePage from '../StoragePage';

const oldAdapter = api.defaults.adapter;
const oldAuth = useAuthStore.getState();
beforeEach(() => {
  api.defaults.adapter = demoAxiosAdapter;
  useSiteStore.setState({ selectedSiteId: null });
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState(oldAuth);
});

it('a viewer can add no appliance and make no pool', async () => {
  signInAs('viewer', ['storage.view', 'controller:read']);
  renderWithProviders(<StoragePage />, { initialPath: '/storage' });
  await screen.findByRole('button', { name: 'New pool' }, { timeout: 15_000 });
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expectDisabled(['Add TrueNAS storage', 'New pool']);
});

it('a site admin with "read" at the site of the appliance reads that, not that the role is missing', async () => {
  signInAs('site_admin', ['storage.view', 'storage.write', 'controller:*']);
  useAuthStore.setState((s) => ({ user: { ...s.user!, site_access: { elsewhere: 'write' } } }));
  renderWithProviders(<StoragePage />, { initialPath: '/storage' });
  const newPool = await screen.findByRole('button', { name: 'New pool' }, { timeout: 15_000 });
  const why = 'Your access lets you view this appliance, but not change anything on it.';
  expect(newPool).toBeDisabled();
  expect(newPool).toHaveAttribute('title', why);
  expect(screen.getByText(why)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Add TrueNAS storage' })).toBeEnabled();
});
