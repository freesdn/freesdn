// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Chinese pass at phone width, 2026-12-19: a tunnel template's topology showed humanized from its key ("Full
 * mesh", "Hub spoke") in every language. It uses the template dialog's own labels now.
 */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { renderWithProviders } from '@/test-utils';
import VPNPage from '../VPNPage';

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('names a template topology with the dialog label', async () => {
  renderWithProviders(<VPNPage />, { initialPath: '/vpn/tunnels', routePath: '/vpn/:tab' });
  expect(await screen.findByText('Hub & spoke')).toBeInTheDocument();
  expect(screen.getByText('Point-to-Point')).toBeInTheDocument();
  expect(screen.queryByText('Hub spoke')).toBeNull();
});
