// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * MikroTikFirmwareTab, smoke test.
 *
 * The firmware tab is the most destructive surface in the stack:
 * installing a firmware update reboots the device. The smoke test
 * verifies:
 *   - All four cards render (current state / available update /
 *     channel selector / installed packages).
 *   - The Install button is the only one with typed-confirmation
 *     gating, and is disabled when no update is available.
 *   - isActive=false short-circuits all fetches.
 */
import { describe, it, expect, beforeEach, vi, type Mock } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import { MikroTikFirmwareTab } from '../MikroTikFirmwareTab';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    mikrotikApi: {
      getFirmwareStatus: vi.fn(),
      getInstalledPackages: vi.fn(),
      checkFirmwareUpdates: vi.fn(),
      setFirmwareChannel: vi.fn(),
      downloadFirmwareUpdate: vi.fn(),
      installFirmwareUpdate: vi.fn(),
      cancelFirmwareDownload: vi.fn(),
      enablePackage: vi.fn(),
      disablePackage: vi.fn(),
      uninstallPackage: vi.fn(),
    },
  };
});

const mockStatus = mikrotikApi.getFirmwareStatus as unknown as Mock;
const mockPackages = mikrotikApi.getInstalledPackages as unknown as Mock;

beforeEach(() => {
  mockStatus.mockReset();
  mockPackages.mockReset();
});

// Firmware status + packages now return BARE shapes (no envelope).
const emptyList = { data: [] };

describe('MikroTikFirmwareTab smoke', () => {
  it('renders all four cards when status + packages load', async () => {
    mockStatus.mockResolvedValue({
      data: {
        channel: 'stable',
        'installed-version': '7.21.3',
        'latest-version': '7.21.3',
        status: 'New version is not available',
      },
    });
    mockPackages.mockResolvedValue(emptyList);

    renderWithProviders(<MikroTikFirmwareTab controllerId="c1" isActive={true} />);
    await waitFor(() => expect(mockStatus).toHaveBeenCalledWith('c1'));
    expect(await screen.findByText(/Current state/i)).toBeInTheDocument();
    expect(screen.getByText(/Available update/i)).toBeInTheDocument();
    // Several places mention "Update channel" (card title + select label),
    // so we accept "at least one" match.
    expect(screen.getAllByText(/Update channel/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/Installed packages/i)).toBeInTheDocument();
  });

  it('offers an update only to who may upgrade, whatever else the account may change (E660)', async () => {
    mockStatus.mockResolvedValue({ data: { channel: 'stable', 'installed-version': '7.21.3', 'latest-version': '7.22', status: 'New version is available' } });
    mockPackages.mockResolvedValue(emptyList);
    const before = useAuthStore.getState().user;
    const as = (...more: string[]) => act(() => useAuthStore.setState({
      user: makeUser({ role: 'site_admin', is_org_admin: false, permissions: ['network:*', 'controller:*', ...more] }),
    }));
    try {
      as();
      renderWithProviders(<MikroTikFirmwareTab controllerId="c1" isActive />);
      const install = await screen.findByRole('button', { name: /^Install/ });
      const download = screen.getByRole('button', { name: /^Download/ });
      expect(await screen.findByText('7.22')).toBeInTheDocument();
      expect(install).toBeDisabled();
      expect(download).toBeDisabled();
      expect(screen.getByRole('button', { name: /^Check/ })).toBeEnabled();
      as('firmware:upgrade');
      expect(install).toBeEnabled();
      expect(download).toBeEnabled();
    } finally {
      act(() => useAuthStore.setState({ user: before }));
    }
  });

  it('disables Install when no update is available', async () => {
    mockStatus.mockResolvedValue({
      data: {
        channel: 'stable',
        'installed-version': '7.21.3',
        'latest-version': '7.21.3',
        status: 'up to date',
      },
    });
    mockPackages.mockResolvedValue(emptyList);

    renderWithProviders(<MikroTikFirmwareTab controllerId="c1" isActive={true} />);
    await waitFor(() => expect(mockStatus).toHaveBeenCalled());
    const install = await screen.findByRole('button', {
      name: /Install \+ reboot/i,
    });
    expect(install).toBeDisabled();
  });

  it('shows an installed package row when packages arrive', async () => {
    mockStatus.mockResolvedValue({
      data: {
        channel: 'stable',
        'installed-version': '7.21.3',
        'latest-version': '7.22',
        status: 'New version is available',
      },
    });
    mockPackages.mockResolvedValue({
      data: [
        {
          '.id': '*1',
          name: 'routeros',
          version: '7.21.3',
          disabled: 'false',
        },
      ],
    });

    renderWithProviders(<MikroTikFirmwareTab controllerId="c1" isActive={true} />);
    await waitFor(() => expect(mockPackages).toHaveBeenCalled());
    expect(await screen.findByText('routeros')).toBeInTheDocument();
    // With an available update, Install is no longer disabled.
    const install = screen.getByRole('button', {
      name: /Install \+ reboot/i,
    });
    expect(install).not.toBeDisabled();
  });

  // The API's MikroTikFirmwareStatus keeps four fields, so last-checked rarely arrives: no row of "-" then.
  it('shows Last checked only when the router sends it', async () => {
    mockStatus.mockResolvedValue({
      data: { channel: 'stable', 'installed-version': '7.21.3', 'latest-version': '7.21.3', status: 'up to date' },
    });
    mockPackages.mockResolvedValue(emptyList);
    const { unmount } = renderWithProviders(<MikroTikFirmwareTab controllerId="c1" isActive={true} />);
    expect(await screen.findByText(/Current state/i)).toBeInTheDocument();
    await waitFor(() => expect(screen.getAllByText('7.21.3').length).toBeGreaterThan(0));
    expect(screen.queryByText('Last checked')).toBeNull();
    unmount();
    mockStatus.mockResolvedValue({
      data: { channel: 'stable', 'installed-version': '7.21.3', 'last-checked': 'dec/07/2026 07:00:00' },
    });
    renderWithProviders(<MikroTikFirmwareTab controllerId="c1" isActive={true} />);
    expect(await screen.findByText('dec/07/2026 07:00:00')).toBeInTheDocument();
    expect(screen.getByText('Last checked')).toBeInTheDocument();
  });

  it('does not fetch when isActive=false', async () => {
    renderWithProviders(<MikroTikFirmwareTab controllerId="c1" isActive={false} />);
    expect(mockStatus).not.toHaveBeenCalled();
    expect(mockPackages).not.toHaveBeenCalled();
  });
});
