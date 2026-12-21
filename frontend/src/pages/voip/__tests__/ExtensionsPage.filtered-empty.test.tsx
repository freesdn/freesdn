// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until 2026-12-08 the Extensions page, filtered to a PBX with no extensions, said "No extensions found. Connect a
 * PBX and sync to import extensions", though that PBX was connected. It now says no results match, with a button
 * that clears the filter. The shared no-results state also named its button "Clear search" when there was no search
 * and the button cleared filters (Phones, NVR list, camera events); it says "Clear filters" then.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { NoResultsState } from '@/components/ui/empty-state';
import ExtensionsPage from '../ExtensionsPage';

const PBX = [
  { id: 'a1111111-1111-4111-8111-111111111111', name: 'Main PBX', pbx_type: 'freepbx', ip_address: '198.51.100.30', api_port: 443, sip_port: 5060, is_active: true, extension_count: 1 },
  { id: 'b2222222-2222-4222-8222-222222222222', name: 'Branch PBX', pbx_type: 'freepbx', ip_address: '198.51.100.31', api_port: 443, sip_port: 5060, is_active: true, extension_count: 0 },
];
const EXTENSIONS = [{ id: 'e1', pbx_id: PBX[0].id, extension_number: '101', display_name: 'Reception', status: 'available' }];
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const path = (config.url ?? '').replace(/\/$/, '');
    const reply = (data: unknown): AxiosResponse => ({ config, data, status: 200, statusText: 'OK', headers: {} });
    if (path === '/voip/pbx') return reply({ items: PBX, total: PBX.length });
    if (path === '/voip/extensions') return reply({ items: EXTENSIONS, total: EXTENSIONS.length });
    return reply({ items: [], total: 0 });
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

it('a PBX filter that hides every extension says no results, and clears the filter', async () => {
  const user = userEvent.setup();
  renderWithProviders(<ExtensionsPage />, { initialPath: `/voip/extensions?pbx=${PBX[1].id}` });
  const none = await screen.findAllByText('No results found');
  expect(none.length).toBeGreaterThan(0);
  expect(screen.queryByText('Connect a PBX and sync to import extensions')).not.toBeInTheDocument();
  await user.click(screen.getAllByRole('button', { name: 'Clear filters' }).pop()!);
  expect(await screen.findByText('Reception')).toBeInTheDocument();
});

it('the no-results button says what it clears', () => {
  const { unmount } = render(<NoResultsState onClear={() => {}} />);
  expect(screen.getByRole('button', { name: 'Clear filters' })).toBeInTheDocument();
  unmount();
  render(<NoResultsState searchQuery="x" onClear={() => {}} />);
  expect(screen.getByRole('button', { name: 'Clear search' })).toBeInTheDocument();
});
