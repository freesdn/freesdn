// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Light-theme keyboard and screen-reader pass, 2026-12-19: a page loading behind grey skeleton blocks said nothing
 * to a screen reader (aria-busy with no text, no heading yet). The shared PageSkeleton and the gateway detail page's
 * own skeleton now carry a "Loading…" status.
 */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { renderWithProviders } from '@/test-utils';
import { PageSkeleton } from '../page-skeleton';
import GatewayDetailPage from '@/pages/firewall/GatewayDetailPage';

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  delete (window as { __demoDelay?: number }).__demoDelay;
});

it.each(['list', 'dashboard', 'detail', 'tabbed'] as const)('PageSkeleton %s says it is loading', (variant) => {
  const { container } = renderWithProviders(<PageSkeleton variant={variant} />);
  const status = screen.getByRole('status');
  expect(status).toHaveTextContent('Loading…');
  // Not under aria-busy (most readers keep busy content quiet), and last, so it adds no gap above the header.
  expect(status.closest('[aria-busy="true"]')).toBeNull();
  expect(container.firstElementChild?.lastElementChild).toBe(status);
});

it('the gateway detail page says it is loading before the gateway answers', async () => {
  (window as { __demoDelay?: number }).__demoDelay = 4000;
  renderWithProviders(<GatewayDetailPage />, {
    initialPath: '/firewall/gateways/66666666-6666-4666-8666-666666666666/nat',
    routePath: '/firewall/gateways/:id/:tab?',
  });
  expect(await screen.findByRole('status')).toHaveTextContent('Loading…');
  expect(screen.queryByRole('heading', { level: 1 })).toBeNull();
});
