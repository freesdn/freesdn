// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Page walk for 27.01: editing the dashboard. A keyboard lost its place at every step (Customize, Remove, Done), a
 * removed widget was not told to a screen reader, an added one landed out of sight below without a word, and with every
 * widget on the page "Add widget" was off without its reason.
 */
import type { InternalAxiosRequestConfig } from 'axios';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useDashboardLayoutStore } from '@/stores/dashboardLayoutStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import DashboardPage from '../DashboardPage';
import { DASHBOARD_WIDGETS } from '../widgets';

vi.mock('@/hooks/useWebSocket', () => ({ useWebSocket: () => ({}) }));
vi.setConfig({ testTimeout: 30_000 });

const oldAdapter = api.defaults.adapter;
beforeEach(() => {
  useSiteStore.setState({ selectedSiteId: null });
  api.defaults.adapter = (config: InternalAxiosRequestConfig) => demoAxiosAdapter(config);
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const edit = async (...ids: string[]) => {
  useDashboardLayoutStore.setState({ enabledWidgets: ids, isCustomizing: false });
  const user = userEvent.setup();
  renderWithProviders(<DashboardPage />);
  await user.click(await screen.findByRole('button', { name: 'Customize' }));
  return user;
};
const removeButton = (title: string) => screen.getByRole('button', { name: `Remove ${title} widget` });

it('keeps the focus on the button that starts and ends the editing', async () => {
  const user = await edit('device-status');
  expect(screen.getByRole('button', { name: 'Done' })).toHaveFocus();
  await user.keyboard('{Enter}');
  expect(screen.getByRole('button', { name: 'Customize' })).toHaveFocus();
});

it('says that a widget was removed and moves the focus to the next one', async () => {
  const user = await edit('device-status', 'network-health', 'quick-actions');
  removeButton('Network health').focus();
  await user.keyboard('{Enter}');
  expect(removeButton('Quick actions')).toHaveFocus();
  expect(screen.getByText('Network health was removed.')).toHaveAttribute('role', 'status');
  // The last of the row: back to the one before it.
  await user.keyboard('{Enter}');
  expect(removeButton('Device status')).toHaveFocus();
  await user.keyboard('{Enter}');
  expect(screen.getByRole('button', { name: 'Restore default layout' })).toHaveFocus();
  expect(screen.getByText(/Click Add widget above/)).toBeInTheDocument();
});

it('says where an added widget is', async () => {
  const user = await edit('device-status');
  await user.click(screen.getByRole('button', { name: 'Add widget' }));
  await user.click(await screen.findByRole('menuitem', { name: /^Quick actions/ }));
  expect(await screen.findByText('Quick actions was added at the end of the page.')).toHaveAttribute('role', 'status');
});

it('with every widget on the page, "Add widget" says so', async () => {
  const user = await edit(...DASHBOARD_WIDGETS.map((w) => w.id));
  const add = screen.getByRole('button', { name: 'Add widget' });
  expect(add).toBeEnabled();
  await user.click(add);
  expect(within(await screen.findByRole('menu')).getByText('All widgets are already on your dashboard.')).toBeInTheDocument();
});
