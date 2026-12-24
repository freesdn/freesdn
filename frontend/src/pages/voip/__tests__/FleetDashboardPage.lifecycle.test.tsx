// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Every state a phone can have has its bar: a phone updating its firmware was in the total and in no bar. */
import type { AxiosResponse } from 'axios';
import { screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoVoipFleetDashboard } from '@/demo/fixtures';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import FleetDashboardPage from '../FleetDashboardPage';

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('the bars add up to the number of phones', async () => {
  renderWithProviders(<FleetDashboardPage />);
  const labels = ['Discovered', 'Onboarding', 'Managed', 'Maintenance', 'Updating firmware', 'Decommissioned'];
  await screen.findByTitle('Updating firmware');
  const counts = labels.map((label) => Number(screen.getByTitle(label).parentElement!.querySelector('.font-mono')!.textContent));
  expect(counts[4]).toBeGreaterThan(0);
  expect(counts.reduce((a, b) => a + b, 0)).toBe(demoVoipFleetDashboard.total_phones);
});

it('adds the firmware versions beyond the first eight up in one row', async () => {
  const by_firmware = Object.fromEntries(Array.from({ length: 11 }, (_, i) => [`1.0.${i}`, i < 8 ? 10 : 1]));
  api.defaults.adapter = async (config) => {
    const reply = await demoAxiosAdapter(config);
    return /fleet/.test(String(config.url)) && reply.data?.by_firmware
      ? ({ ...reply, data: { ...reply.data, total_phones: 83, by_firmware } } as AxiosResponse) : reply;
  };
  renderWithProviders(<FleetDashboardPage />);
  const row = (await screen.findByText('Others (3)')).parentElement as HTMLElement;
  expect(row).toHaveTextContent('Others (3)34%');
});
