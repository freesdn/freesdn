// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Error-state sweep of 2026-12-19: with the camera read failing, /cameras/list showed its error banner and, under
 * it, "0 cameras · 0 online", four cards of zeros and an empty table ("No cameras available"): counts the server
 * never gave. The demo adapter's sweep hook (window.__demoFail) fails the reads as the sweep did.
 */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { ToastProvider } from '@/components/ui/toast';
import { TooltipProvider } from '@/components/ui/tooltip';
import CamerasPage from '../CamerasPage';

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; (window as { __demoFail?: string }).__demoFail = '^/cameras'; });
afterEach(() => { api.defaults.adapter = oldAdapter; delete (window as { __demoFail?: string }).__demoFail; });

it('says the cameras could not be read instead of counting none', async () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/cameras/list']}>
        <ToastProvider><TooltipProvider>
          <Routes><Route path="/cameras/list" element={<CamerasPage />} /></Routes>
        </TooltipProvider></ToastProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  expect(await screen.findByText('Failed to load cameras')).toBeInTheDocument();
  expect(screen.getAllByText('Could not be read')).toHaveLength(4);
  expect(screen.queryByText(/^0 cameras/)).toBeNull();
  expect(screen.queryByText(/No cameras available/)).toBeNull();
});

// Review of 2026-12-19: the list hid its table on any failed read with no rows on screen, so a client-side filter
// that matched nothing plus one failed 30 s refresh blanked a loaded list. Only a list never read hides it. The
// filtered-out list also said "No cameras available" though 21 were loaded.
it('keeps a loaded, filtered list when a refresh fails', async () => {
  delete (window as { __demoFail?: string }).__demoFail;
  // No camera has PTZ, so "PTZ only" leaves no rows.
  api.defaults.adapter = async (config) => {
    const res = await demoAxiosAdapter(config);
    if (/^\/?cameras\/?$/.test(String(config.url)) && Array.isArray((res.data as { items?: unknown[] })?.items)) {
      res.data = { ...(res.data as object), items: (res.data as { items: object[] }).items.map((c) => ({ ...c, has_ptz: false })) };
    }
    return res;
  };
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/cameras/list']}>
        <ToastProvider><TooltipProvider>
          <Routes><Route path="/cameras/list" element={<CamerasPage />} /></Routes>
        </TooltipProvider></ToastProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await screen.findByRole('table');
  await screen.findAllByRole('row');
  fireEvent.click(within((await screen.findByText('PTZ only')).closest('label')!).getByRole('checkbox'));
  // Loaded cameras hidden by a filter are not "no cameras configured".
  expect(await screen.findByText('No cameras match these filters')).toBeInTheDocument();
  expect(screen.queryByText(/Items will appear here once added/)).toBeNull();
  (window as { __demoFail?: string }).__demoFail = '^/cameras';
  await act(async () => { await client.refetchQueries({ queryKey: ['cameras'] }); });
  expect(await screen.findByText('Failed to load cameras')).toBeInTheDocument();
  // The loaded list and its filter message stay under the banner.
  expect(screen.getByText('No cameras match these filters')).toBeInTheDocument();
  const clear = screen.getAllByRole('button', { name: 'Clear filters' });
  fireEvent.click(clear[clear.length - 1]);
  expect(await screen.findByRole('table')).toBeInTheDocument();
});
