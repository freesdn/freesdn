// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A package Disable or Uninstall asks first. Until 2026-12-08 both staged on one click of a row button, and nothing
 * said that RouterOS acts on either only at the next reboot, or that an uninstalled package needs its .npk to come
 * back. Both now open a dialog that says so, and stage only from its confirm button.
 */
import { beforeEach, expect, it, vi, type Mock } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { MikroTikFirmwareTab } from '../MikroTikFirmwareTab';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    mikrotikApi: {
      getFirmwareStatus: vi.fn(() =>
        Promise.resolve({ data: { channel: 'stable', 'installed-version': '7.21.3', 'latest-version': '7.21.3' } }),
      ),
      getInstalledPackages: vi.fn(() =>
        Promise.resolve({ data: [{ '.id': '*2', name: 'wireless', version: '7.21.3', disabled: 'false' }] }),
      ),
      checkFirmwareUpdates: vi.fn(),
      setFirmwareChannel: vi.fn(),
      downloadFirmwareUpdate: vi.fn(),
      installFirmwareUpdate: vi.fn(),
      cancelFirmwareDownload: vi.fn(),
      enablePackage: vi.fn(),
      disablePackage: vi.fn(() => Promise.resolve({ data: {} })),
      uninstallPackage: vi.fn(() => Promise.resolve({ data: {} })),
    },
  };
});

beforeEach(() => vi.clearAllMocks());

async function renderTab() {
  renderWithProviders(<MikroTikFirmwareTab controllerId="c1" isActive={true} />);
  expect(await screen.findByText('wireless')).toBeInTheDocument();
}

it('stages an uninstall only after the dialog is confirmed', async () => {
  await renderTab();
  fireEvent.click(screen.getByRole('button', { name: 'Uninstall: wireless' }));
  expect(await screen.findByText('Uninstall package wireless?')).toBeInTheDocument();
  expect(screen.getByRole('dialog')).toHaveTextContent(/at its next reboot, not now/);
  expect(mikrotikApi.uninstallPackage).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', { name: 'Stage uninstall' }));
  await waitFor(() => expect(mikrotikApi.uninstallPackage).toHaveBeenCalledWith('c1', 'wireless'));
});

it('stages nothing when the disable dialog is cancelled', async () => {
  await renderTab();
  fireEvent.click(screen.getByRole('button', { name: 'Disable: wireless' }));
  expect(await screen.findByText('Disable package wireless?')).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByText('Disable package wireless?')).toBeNull());
  expect((mikrotikApi.disablePackage as unknown as Mock).mock.calls).toHaveLength(0);
});
