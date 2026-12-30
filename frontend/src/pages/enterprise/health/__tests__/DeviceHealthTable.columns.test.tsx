// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Device health: the least width of the device's name is for a phone only. On a desktop it took the room of the site,
 * and "HQ Campus" stood on two lines in every row.
 */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';

import { DeviceHealthTable } from '../components/DeviceHealthTable';
import { enterpriseApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  enterpriseApi: { listDeviceHealth: vi.fn() },
}));

it('keeps the least width of the name to a phone', async () => {
  vi.mocked(enterpriseApi.listDeviceHealth).mockResolvedValue({
    data: { devices: [{ device_id: 'd1', device_name: 'HQ-IDF2-SW-02', device_type: 'switch', site_name: 'HQ Campus', health_score: 0, health_status: 'critical', updated_at: '2026-12-30T09:58:00Z' }], total: 1 },
  } as never);
  renderWithProviders(<DeviceHealthTable />);
  const cell = (await screen.findByRole('link', { name: 'HQ-IDF2-SW-02' })).closest('td')!;
  expect(cell).toHaveClass('max-sm:min-w-32');
  expect(cell).not.toHaveClass('min-w-32');
});
