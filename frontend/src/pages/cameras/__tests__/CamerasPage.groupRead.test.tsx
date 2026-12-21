// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Camera groups whose read failed say so. Until 2026-12-08 a failed groups read listed no groups with no word why,
 * and a group whose members could not be read showed every camera under the group's name.
 */
import { afterEach, expect, it } from 'vitest';
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoCameraGroups, demoCameras } from '@/demo/fixtures';
import { ToastProvider } from '@/components/ui/toast';
import { TooltipProvider } from '@/components/ui/tooltip';
import CamerasPage from '../CamerasPage';

const oldAdapter = api.defaults.adapter;

/** The demo answers, except the reads `fail` picks, which answer 502 with a reason. */
function failing(fail: (config: InternalAxiosRequestConfig) => boolean) {
  api.defaults.adapter = async (config) => {
    if (fail(config)) {
      const response = { config, status: 502, statusText: '502', headers: {}, data: { detail: 'The groups store did not answer.' } } as AxiosResponse;
      throw Object.assign(new Error('Request failed'), { isAxiosError: true, response, config });
    }
    return (demoAxiosAdapter as (c: InternalAxiosRequestConfig) => Promise<AxiosResponse>)(config);
  };
}

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/cameras']}>
        <ToastProvider>
          <TooltipProvider>
            <Routes>
              <Route path="/cameras" element={<CamerasPage />} />
            </Routes>
          </TooltipProvider>
        </ToastProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

it('says a failed groups read failed, instead of listing no groups', async () => {
  failing((c) => c.method === 'get' && c.url === '/cameras/groups/');
  renderPage();
  expect((await screen.findAllByText('The groups store did not answer.')).length).toBeGreaterThan(0);
}, 20_000);

it("shows no camera under a group whose members could not be read, and says why", async () => {
  failing((c) => c.method === 'get' && /^\/cameras\/groups\/[^/]+$/.test(c.url ?? ''));
  renderPage();
  const camera = demoCameras[0].name;
  expect((await screen.findAllByText(camera)).length).toBeGreaterThan(0);
  const shownBefore = screen.getAllByText(camera).length;
  const [group] = await screen.findAllByText(demoCameraGroups[0].name);
  fireEvent.click(group);
  expect((await screen.findAllByText('The groups store did not answer.')).length).toBeGreaterThan(0);
  // The camera's card is gone from the grid (its name may still sit in the sidebar's filters).
  await waitFor(() => expect(screen.queryAllByText(camera).length).toBeLessThan(shownBefore));
  expect(screen.queryByText(/No cameras/)).not.toBeInTheDocument();
}, 20_000);
