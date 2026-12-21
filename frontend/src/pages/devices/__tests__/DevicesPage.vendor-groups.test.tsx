// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * SORT E90 (lab, 2026-12-19): "By vendor" showed "OPNsense 1/9" and "opnsense 1/9" as two groups, and raw ids
 * ("pfsense") next to names. One group per vendor whatever its case, shown by its display name.
 */
import { expect, it, vi, type Mock } from 'vitest';
import { screen, within } from '@testing-library/react';
import DevicesPage from '@/pages/devices/DevicesPage';
import { devicesApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import { makeDevice } from '@/test-utils/factories';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, devicesApi: { getAll: vi.fn(), getById: vi.fn(), getStats: vi.fn() } };
});

it('groups a vendor once whatever its case, by its display name', async () => {
  (devicesApi.getAll as unknown as Mock).mockResolvedValue({
    data: {
      items: [
        { ...makeDevice({ name: 'fw-a' }), manufacturer: 'OPNsense' },
        { ...makeDevice({ name: 'fw-b' }), manufacturer: 'opnsense' },
        { ...makeDevice({ name: 'fw-c' }), manufacturer: 'pfsense' },
      ],
    },
  });
  (devicesApi.getStats as unknown as Mock).mockResolvedValue({ data: null });
  renderWithProviders(<DevicesPage />);
  const card = (await screen.findByText('By vendor')).closest('[class*="rounded"]') as HTMLElement;
  expect(await within(card).findAllByText('OPNsense')).toHaveLength(1);
  expect(within(card).queryByText('opnsense')).toBeNull();
  expect(within(card).getByText('pfSense')).toBeInTheDocument();
});
