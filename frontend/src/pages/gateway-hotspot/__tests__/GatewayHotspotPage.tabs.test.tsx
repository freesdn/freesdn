// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A controller without the hotspot parts has only the tab Pending. Until 2026-12-26 no tab was selected then, and the
 * content of the hidden tab Operators stayed open under it.
 */
import { screen } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { controllersApi } from '@/lib/api/controllers';
import { gatewayHotspotApi } from '@/lib/api/gatewayHotspot';
import { renderWithProviders } from '@/test-utils';
import GatewayHotspotPage from '../GatewayHotspotPage';

const caps = (...capabilities: string[]) =>
  vi.spyOn(controllersApi, 'getCapabilities').mockResolvedValue({ data: { controller_id: 'c1', capabilities, by_device_type: {} } } as never);

beforeEach(() => {
  vi.restoreAllMocks();
  vi.spyOn(gatewayHotspotApi, 'listOperators').mockResolvedValue({ data: { items: [] } } as never);
  vi.spyOn(gatewayHotspotApi, 'getSmsGateway').mockResolvedValue({ data: { item: {} } } as never);
  vi.spyOn(gatewayHotspotApi, 'listFreeAuthPolicies').mockResolvedValue({ data: { items: [] } } as never);
  vi.spyOn(gatewayHotspotApi, 'listPending').mockResolvedValue({ data: [] } as never);
});

const open = (tab = '') =>
  renderWithProviders(<GatewayHotspotPage />, { initialPath: `/gateway/hotspot?controller=c1&site=s1${tab}`, routePath: '/gateway/hotspot' });

it('opens the first tab the controller has', async () => {
  caps('health');
  open();
  expect(await screen.findByRole('tab', { name: /Pending/, selected: true })).toBeInTheDocument();
  expect(screen.getAllByRole('tab')).toHaveLength(1);
  expect(screen.queryByText('Hotspot operators')).not.toBeInTheDocument();
});

it('leaves a tab of the address that the controller lacks', async () => {
  caps('hotspot.operators');
  open('&tab=sms');
  expect(await screen.findByRole('tab', { name: /Operators/, selected: true })).toBeInTheDocument();
  expect(screen.getAllByRole('tab')).toHaveLength(2);
});
