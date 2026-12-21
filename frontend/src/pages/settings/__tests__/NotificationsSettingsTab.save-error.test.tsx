// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A refused preferences save said only "Failed to save preferences". The backend says why: since E61 (2026-12-19) a
 * value starting with "fernet:" is refused with a 422 and a fixed sentence. The page now shows the backend's words.
 */
import { AxiosError, AxiosHeaders, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { renderWithProviders } from '@/test-utils';
import { NotificationsSettingsTab } from '../NotificationsSettingsTab';

const REFUSED = 'A setting may not start with "fernet:".';
const oldAdapter = api.defaults.adapter;
beforeEach(() => {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.method === 'put' && String(config.url).endsWith('/notifications/preferences')) {
      const response = {
        data: { error: { code: 422, message: REFUSED, request_id: 'req-1' } },
        status: 422, statusText: 'Unprocessable Entity', headers: new AxiosHeaders(), config,
      } as AxiosResponse;
      throw new AxiosError('Request failed with status code 422', AxiosError.ERR_BAD_REQUEST, config, {}, response);
    }
    return demoAxiosAdapter(config);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

it("shows the backend's reason when a save is refused", async () => {
  const user = userEvent.setup();
  renderWithProviders(<NotificationsSettingsTab />);
  await user.click(await screen.findByRole('button', { name: 'Save preferences' }));
  expect(await screen.findByRole('alert')).toHaveTextContent(REFUSED);
});
