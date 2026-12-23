// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The first card a visitor of the demo sees: its three links lead somewhere with something to see. */
import type { InternalAxiosRequestConfig } from 'axios';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { DemoStartCard } from '../DemoStartCard';
import { demoAxiosAdapter } from '../mockApi';

const mode = vi.hoisted(() => ({ isDemoMode: true }));
vi.mock('../mode', async () => ({
  ...(await vi.importActual<typeof import('../mode')>('../mode')),
  get isDemoMode() { return mode.isDemoMode; },
}));

const read = async (url: string, params?: Record<string, unknown>) =>
  (await demoAxiosAdapter({ url, method: 'get', params, headers: {} } as InternalAxiosRequestConfig)).data;

beforeEach(() => {
  sessionStorage.clear();
  mode.isDemoMode = true;
});

it('links to a firewall that has changes waiting', async () => {
  renderWithProviders(<DemoStartCard />);
  const links = screen.getAllByRole('link').map((a) => a.getAttribute('href')!);
  expect(links).toHaveLength(3);
  const id = links[1].split('/').pop()!;
  expect((await read(`/firewall/gateways/${id}`)).id).toBe(id);
  expect(links[2]).toBe(`/gateway/pending?controller=${id}`);
  expect((await read(`/gateway-vpn/changes/by-gateway/${id}`, { status: 'pending' })).length).toBeGreaterThan(0);
});

it('stays closed once closed, and is not there outside the demo', async () => {
  const first = renderWithProviders(<DemoStartCard />);
  await userEvent.click(screen.getByRole('button', { name: 'Close this card' }));
  expect(screen.queryByRole('link')).not.toBeInTheDocument();
  first.unmount();
  const second = renderWithProviders(<DemoStartCard />);
  expect(screen.queryByRole('link')).not.toBeInTheDocument();
  second.unmount();
  sessionStorage.clear();
  mode.isDemoMode = false;
  renderWithProviders(<DemoStartCard />);
  expect(screen.queryByRole('link')).not.toBeInTheDocument();
});
