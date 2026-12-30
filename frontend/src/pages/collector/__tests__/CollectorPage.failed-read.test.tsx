// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Refresh read only the log stream again: after one failed read of the settings the note at the top and the switched
 * off "Configure" stayed until the whole page was loaded again. A failed stream did not say why.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { AxiosError } from 'axios';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import CollectorPage from '../CollectorPage';

vi.setConfig({ testTimeout: 20_000 });

const oldAdapter = api.defaults.adapter;
const oldHasPermission = useAuthStore.getState().hasPermission;
let down: RegExp | null;

beforeEach(() => {
  useAuthStore.setState({ hasPermission: () => true });
  api.defaults.adapter = async (c: InternalAxiosRequestConfig) => {
    if (down?.test(String(c.url))) {
      const response = { config: c, data: { error: { code: 503, message: 'The log database is away' } }, status: 503, statusText: '', headers: {} } as AxiosResponse;
      throw new AxiosError('failed', 'ERR_BAD_RESPONSE', c, null, response);
    }
    return demoAxiosAdapter(c);
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ hasPermission: oldHasPermission });
});

it('Refresh reads the settings again after they could not be read', async () => {
  down = /\/collector\/config$/;
  const user = userEvent.setup();
  renderWithProviders(<CollectorPage />);
  expect(await screen.findByText(/Some data failed to load/)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Configure' })).toBeDisabled();
  down = null;
  await waitFor(() => expect(screen.getByRole('button', { name: 'Refresh' })).not.toHaveAttribute('aria-busy'));
  await user.click(screen.getByRole('button', { name: 'Refresh' }));
  await waitFor(() => expect(screen.getByRole('button', { name: 'Configure' })).toBeEnabled());
});

it('a log stream that could not be read says why', async () => {
  down = /\/collector\/logs$/;
  renderWithProviders(<CollectorPage />);
  expect(await screen.findByText('The log database is away')).toBeInTheDocument();
});
