// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The update badges compare against the whole catalogue: the route pages by `per_page`, 20 by default, 100 at most. */
import type { AxiosResponse } from 'axios';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { waitFor } from '@testing-library/react';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import PluginsPage from '../PluginsPage';

const oldAdapter = api.defaults.adapter;
let asked: URL[] = [];
beforeEach(() => {
  asked = [];
  api.defaults.adapter = async (config) => {
    asked.push(new URL(api.getUri(config), 'http://localhost'));
    return { config, data: [], status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('asks for the largest page the catalogue gives', async () => {
  renderWithProviders(<PluginsPage />);
  const catalogue = () => asked.find((url) => /\/marketplace\/plugins\/?$/.test(url.pathname));
  await waitFor(() => expect(catalogue()).toBeDefined());
  expect(catalogue()!.searchParams.get('per_page')).toBe('100');
});
