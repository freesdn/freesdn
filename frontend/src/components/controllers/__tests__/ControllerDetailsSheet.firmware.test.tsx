// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The firmware line of the controller sheet: a version nobody compared is neither up to date nor behind. */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';

import { ControllerDetailsSheet } from '../ControllerDetailsSheet';
import { controllersApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api/controllers', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api/controllers')>('@/lib/api/controllers');
  return { ...actual, controllersApi: { ...actual.controllersApi, getMetadata: vi.fn() } };
});

const row = (name: string, needs: boolean | null, latest: string | null = null) => ({
  mac: `mac-of-${name}`, name, current: '1.0', latest, needs_upgrade: needs,
});
function open(type: string, firmware: Record<string, unknown>) {
  vi.mocked(controllersApi.getMetadata).mockResolvedValue({
    data: { runtime_status: {}, devices: [], firmware, sync: { error_history: [] } },
  } as never);
  const controller = {
    id: 'c-1', name: 'Lab', controller_type: type, host: 'controller.example.invalid', port: 443, status: 'connected',
    is_active: true, use_ssl: true, verify_ssl: true, sync_enabled: true, sync_interval_seconds: 300, site_id: 's-1',
  };
  return renderWithProviders(
    <ControllerDetailsSheet controller={controller as never} open onOpenChange={() => {}} onEdit={() => {}} onSync={() => {}} />,
  );
}
beforeEach(() => vi.clearAllMocks());

describe('the firmware of a controller', () => {
  it('counts only what was compared (today a device without a verdict counts as up to date)', async () => {
    open('omada', { total_devices: 3, up_to_date: 2, needs_upgrade: 1, devices: [row('SW1', false), row('SW2', null), row('SW3', true, '2.0')] });
    expect(await screen.findByText('1/3 up to date')).toBeInTheDocument();
    expect(screen.getByText('1 not compared with a newer version')).toBeInTheDocument();
    expect(screen.getByText('SW3')).toBeInTheDocument();
  });

  it('says nothing about being up to date when no version was compared', async () => {
    open('proxmox', { total_devices: 1, up_to_date: 1, needs_upgrade: 0, devices: [row('pve', false)] });
    expect(await screen.findByText('1 not compared with a newer version')).toBeInTheDocument();
    expect(screen.queryByText(/up to date/)).not.toBeInTheDocument();
  });
});

it('draws no PoE bar when a switch does not say what it draws', async () => {
  vi.mocked(controllersApi.getMetadata).mockResolvedValue({
    data: {
      runtime_status: {}, devices: [], sync: { error_history: [] },
      poe_budget: { total_budget_watts: 370, total_consumed_watts: null, total_remaining_watts: null, switches_with_poe: 2 },
    },
  } as never);
  renderWithProviders(<ControllerDetailsSheet controller={{ id: 'c-1', name: 'Lab', controller_type: 'omada', host: 'c.example.invalid', port: 443, status: 'connected', is_active: true } as never} open onOpenChange={() => {}} onEdit={() => {}} onSync={() => {}} />);
  expect(await screen.findByText('Not every PoE switch says how much it draws, so there is no total.')).toBeInTheDocument();
  expect(document.querySelector('.bg-success[style*="width"]')).toBeNull();
});
