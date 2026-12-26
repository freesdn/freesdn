// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A mesh that somebody took down is named: "no other devices" is said only about a mesh that was read. */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils/render';
import OverlayDiscoveryTab from '../OverlayDiscoveryTab';

const discover = vi.hoisted(() => vi.fn());
vi.mock('@/lib/api', async (orig) => {
  const real = await orig<typeof import('@/lib/api')>();
  return { ...real, vpnApi: { ...real.vpnApi, getDiscovery: discover } };
});

it('names the mesh that is off', async () => {
  discover.mockResolvedValue({ data: { devices: [], count: 0, mode: 'sidecar', unread: [], disconnected: ['tailscale'] } });
  renderWithProviders(<OverlayDiscoveryTab active />);
  expect(await screen.findByText(/Not connected: Tailscale/)).toBeInTheDocument();
  expect(screen.queryByText('No devices discovered')).not.toBeInTheDocument();
});
