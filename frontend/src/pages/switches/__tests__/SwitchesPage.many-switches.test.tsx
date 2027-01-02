// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A network with many switches under live events: every event has the list read again. The page drew every switch each
 * time, and a phone stopped for more than three seconds with 451 of them.
 */
import type { AxiosResponse } from 'axios';
import { act, cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import SwitchesPage from '../SwitchesPage';

const drawn = vi.hoisted(() => ({ rows: [] as string[] }));
vi.mock('@/components/ui/type-badge', async (original) => ({
  ...(await original<typeof import('@/components/ui/type-badge')>()),
  vendorLabel: (vendor: string) => {
    drawn.rows.push(vendor);
    return vendor;
  },
}));

const oldAdapter = api.defaults.adapter;
const COUNT = 60;
let changed: Record<string, unknown> = {};
const switches = () => Array.from({ length: COUNT }, (_, i) => ({
  id: `sw-${i}`, name: `SW-${i}`, model: 'M', vendor: `vendor-${i}`, site_id: 's1', site_name: 'HQ Campus',
  total_ports: 24, poe_ports: 24, sfp_ports: 0, status: 'online', uptime: 1000, cpu_usage: 3, memory_usage: 20,
  ports_up: 1100, ports_down: 0, ports_disabled: 0, poe_budget: 1500, poe_used: 40, ...(i === 7 ? changed : {}),
}));

beforeEach(() => {
  drawn.rows = [];
  changed = {};
  api.defaults.adapter = async (config) => {
    const path = (config.url ?? '').replace(/\/$/, '');
    const data = path === '/switches' ? { items: switches(), total: COUNT } : path === '/switches/profiles' ? [] : { items: [], total: 0 };
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

/** The first 40 stand at once, the others follow in slices. */
const allDrawn = () => waitFor(() => expect(screen.getAllByTestId('switch-row-header')).toHaveLength(COUNT));

it('draws only the switch that changed when the list is read again', async () => {
  const { queryClient } = renderWithProviders(<SwitchesPage />, { initialPath: '/switches', routePath: '/switches' });
  await allDrawn();
  drawn.rows = [];
  changed = { status: 'offline' };
  await act(() => queryClient.invalidateQueries({ queryKey: ['switches'] }));

  const row = screen.getByText('SW-7').closest<HTMLElement>('[data-testid="switch-row-header"]')!;
  expect(await within(row).findByText('Offline')).toBeInTheDocument();
  expect([...new Set(drawn.rows)]).toEqual(['vendor-7']);
});

it('opens one switch without drawing the others, and shows its figures', async () => {
  renderWithProviders(<SwitchesPage />, { initialPath: '/switches', routePath: '/switches' });
  await allDrawn();
  drawn.rows = [];
  await userEvent.click(screen.getByRole('button', { name: /SW-3$/, expanded: false }));

  expect(await screen.findByText('Uptime')).toBeInTheDocument();
  expect([...new Set(drawn.rows)]).toEqual(['vendor-3']);
});

it('writes the ports and the PoE budget of all switches with a thousands sign', async () => {
  renderWithProviders(<SwitchesPage />, { initialPath: '/switches', routePath: '/switches' });
  expect(await screen.findByText('66,000 / 1,440')).toBeInTheDocument();
  expect(screen.getByText(/90,000 W/)).toBeInTheDocument();
});
