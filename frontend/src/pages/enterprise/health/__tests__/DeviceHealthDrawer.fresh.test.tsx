// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The list of devices polls, the drawer in front of it kept a score for 5 minutes: the two did not agree. */
import type { AxiosResponse } from 'axios';
import { screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import { DeviceHealthDrawer } from '../components/DeviceHealthDrawer';

const oldAdapter = api.defaults.adapter;
let asked = 0;
beforeEach(() => {
  asked = 0;
  api.defaults.adapter = async (config) => {
    if (/\/devices\/dev-1\/health$/.test(String(config.url))) asked += 1;
    return (await demoAxiosAdapter(config)) as AxiosResponse;
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('reads the score again when the drawer is opened again', async () => {
  const queryClient = makeTestQueryClient();
  // As in the app: what was read counts as fresh for 5 minutes.
  queryClient.setDefaultOptions({ queries: { retry: false, staleTime: 300_000, gcTime: Infinity } });
  const drawer = <DeviceHealthDrawer deviceId="dev-1" deviceName="Core switch" onClose={() => {}} />;
  const first = renderWithProviders(drawer, { queryClient });
  await waitFor(() => expect(asked).toBe(1));
  await screen.findByText('Core switch');
  // The first answer must be there: a drawer opened while it is under way shares that request.
  await waitFor(() => expect(queryClient.isFetching()).toBe(0));
  first.unmount();
  renderWithProviders(drawer, { queryClient });
  await waitFor(() => expect(asked).toBe(2));
});
