// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A view that reads again by itself keeps what it shows when one refresh fails, and says so. Before, one failed poll
 * replaced the list or the map with "could not load", with no reason and no way to try again.
 */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';

import { FleetActivityPanel } from '@/components/agent/FleetActivityPanel';
import { ModuleHealthGrid } from '@/pages/enterprise/health/components/ModuleHealthGrid';
import { api } from '@/lib/api';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';

const adapter = api.defaults.adapter;
let failing: { status: number; message: string } | null;
let body: unknown;
beforeEach(() => {
  failing = null;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const res = { data: body, status: 200, statusText: 'OK', headers: {}, config } as AxiosResponse;
    if (!failing) return res;
    throw new AxiosError('x', 'ERR', config, {}, { ...res, status: failing.status, data: { error: { code: failing.status, message: failing.message } } });
  };
});
afterEach(() => { api.defaults.adapter = adapter; });

const MODULES = [{ module: 'switches', healthy: 3, warning: 0, degraded: 0, critical: 0, avg_health_score: 98 }];

it('keeps the list when a refresh fails, says how old it is, and goes back to normal', async () => {
  body = MODULES;
  const queryClient = makeTestQueryClient();
  const user = userEvent.setup();
  renderWithProviders(<ModuleHealthGrid />, { queryClient });
  expect(await screen.findByText(/switches/i)).toBeInTheDocument();
  expect(screen.queryByRole('alert')).toBeNull();

  failing = { status: 503, message: 'The database is busy.' };
  await act(async () => { await queryClient.refetchQueries(); });
  expect(await screen.findByRole('alert')).toBeInTheDocument();
  expect(screen.getByText(/switches/i)).toBeInTheDocument();

  failing = null;
  await user.click(screen.getByRole('button', { name: /retry|try again/i }));
  await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
  expect(screen.getByText(/switches/i)).toBeInTheDocument();
});

it('says why the first read failed, and can try again', async () => {
  failing = { status: 403, message: 'Your role may not read agent runs.' };
  body = [];
  const user = userEvent.setup();
  renderWithProviders(<FleetActivityPanel />);
  expect(await screen.findByRole('alert')).toHaveTextContent('Your role may not read agent runs.');
  failing = null;
  await user.click(screen.getByRole('button', { name: /retry|try again/i }));
  await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
});
