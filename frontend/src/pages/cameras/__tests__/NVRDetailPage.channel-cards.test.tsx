// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The NVR channel cards keep their badges inside the card at phone width.
 *
 * At 390 px the grid has two columns, so a card is about 170 px wide. Its
 * meta row ("Ch 1", the IP address, PTZ, Audio, REC) was a single nowrap
 * flex line inside a card that hides its overflow: the line needs about
 * 186 px, so the last badges were cut off by about 16 px. The row now wraps,
 * the address truncates rather than pushing the badges out, and the name
 * gives way to the status badge. Layout itself is not measured here (no CSS
 * engine in the test DOM); the classes that make it wrap are.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import NVRDetailPage from '../NVRDetailPage';

const NVR_ID = '3c4d5e6f-1111-4222-8333-444455556666';
const oldAdapter = api.defaults.adapter;
let tokenRefused = false;

beforeEach(() => {
  tokenRefused = false;
  useAuthStore.setState({
    user: { id: 'u', username: 'u', organization_id: 'o', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    let data: unknown = {};
    if (config.url?.endsWith('/stream-token')) {
      if (tokenRefused) throw new Error('refused');
      data = { token: 't' };
    }
    if (config.url === `/cameras/nvrs/${NVR_ID}`) data = { id: NVR_ID, name: 'Main NVR', status: 'offline', vendor: 'hikvision', ip_address: '198.51.100.40' };
    if (config.url === `/cameras/nvrs/${NVR_ID}/channels`) {
      data = { items: [{ id: 'c1', name: 'Loading dock north entrance', channel_id: 1, ip_address: '198.51.100.101', status: 'online', has_ptz: true, has_audio: true, is_recording: true }] };
    }
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('wraps the channel meta row instead of clipping its badges', async () => {
  renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${NVR_ID}/channels`, routePath: '/cameras/nvrs/:id/:tab' });
  const meta = await screen.findByTestId('nvr-channel-meta');
  expect(meta.className).toMatch(/\bflex-wrap\b/);
  expect(meta.className).toMatch(/\bmin-w-0\b/);
  expect(within(meta).getByText('PTZ')).toBeInTheDocument();
  const address = within(meta).getByText('198.51.100.101');
  expect(address.className).toMatch(/\btruncate\b/);
  const name = screen.getAllByText('Loading dock north entrance').find((el) => el.closest('[role="button"]'));
  expect(name?.className).toMatch(/\btruncate\b/);
  expect(name?.className).toMatch(/\bmin-w-0\b/);
});

it('keeps a channel in the table a row: it holds a checkbox and a menu', async () => {
  renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${NVR_ID}/channels`, routePath: '/cameras/nvrs/:id/:tab' });
  const row = (await screen.findByRole('checkbox', { name: /Loading dock north entrance/ })).closest('tr')!;
  expect(row).not.toHaveAttribute('role');
  // It is a stop of the keyboard, so it says which channel it is.
  expect(row).toHaveAttribute('aria-label', 'Loading dock north entrance');
  expect(row).toHaveAttribute('tabindex', '0');
});

describe('the picture of an online channel', () => {
  // Every card is on screen.
  beforeEach(() => {
    vi.stubGlobal('IntersectionObserver', class {
      constructor(private seen: (entries: { isIntersecting: boolean }[]) => void) {}
      observe() { this.seen([{ isIntersecting: true }]); }
      disconnect() {}
    });
  });
  afterEach(() => vi.unstubAllGlobals());
  const open = async () => {
    renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${NVR_ID}/channels`, routePath: '/cameras/nvrs/:id/:tab' });
    return (await screen.findByRole('img', { name: 'Loading dock north entrance' })) as HTMLImageElement;
  };

  // Walk of 2026-12-26: both left the card on its spinner for good.
  it('says so when the recorder gives none, until one comes', async () => {
    const img = await open();
    await waitFor(() => expect(img.src).toContain('snapshot'));
    expect(screen.queryByText('Snapshot unavailable')).toBeNull();
    fireEvent.error(img);
    expect(screen.getByText('Snapshot unavailable')).toBeInTheDocument();
    fireEvent.load(img);
    expect(screen.queryByText('Snapshot unavailable')).toBeNull();
  });

  it('says so when FreeSDN gives no address for it', async () => {
    tokenRefused = true;
    await open();
    expect(await screen.findByText('Snapshot unavailable')).toBeInTheDocument();
  });
});
