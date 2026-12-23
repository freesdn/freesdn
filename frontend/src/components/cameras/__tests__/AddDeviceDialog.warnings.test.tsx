// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Importing a recorder can come back with something to look at: the same recorder is here already, on another port.
 * The last step showed only the cameras.
 */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { nvrApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import { AddDeviceDialog } from '../AddDeviceDialog';

vi.setConfig({ testTimeout: 20_000 });
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    nvrApi: { ...actual.nvrApi, discover: vi.fn(), import: vi.fn() },
    sitePickerQuery: { queryKey: ['sites', 'picker'], queryFn: async () => ({ data: { items: [{ id: 's-1', name: 'Annex' }], total: 1 } }) },
  };
});

const WARNING = 'The recorder "Annex recorder" is already here at this address, on port 80, with the same MAC address.';
const channel = { channel_id: 1, name: 'Gate', enabled: true, online: true, source_ip: '192.0.2.21' };

it.each([[[WARNING], 1], [undefined, 0]])('shows what the server says about an import: %j', async (warnings, alerts) => {
  useSiteStore.setState({ selectedSiteId: 's-1' });
  vi.mocked(nvrApi.discover).mockResolvedValue({ data: { device_type: 'nvr', nvr: { name: 'Recorder' }, channels: [channel] } } as never);
  vi.mocked(nvrApi.import).mockResolvedValue({
    data: { nvr_id: 'n', nvr_name: 'Recorder', cameras_imported: 1, cameras_skipped: 0, cameras: [{ id: 'c', name: 'Gate' }], warnings },
  } as never);
  const user = userEvent.setup();
  renderWithProviders(<AddDeviceDialog open onOpenChange={vi.fn()} />);
  await fillIn(user, await screen.findByRole('textbox', { name: 'NVR / camera IP address' }), '192.0.2.20');
  await fillIn(user, screen.getByLabelText('Password'), 'example');
  await user.click(screen.getByRole('button', { name: 'Discover channels' }));
  await user.click(await screen.findByRole('button', { name: /^Import/ }));
  expect(await screen.findByText('Import complete')).toBeInTheDocument();
  expect(screen.queryAllByRole('alert').map((e) => e.textContent)).toEqual(Array(alerts).fill(WARNING));
});
