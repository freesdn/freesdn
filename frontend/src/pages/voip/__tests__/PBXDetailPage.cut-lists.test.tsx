// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The server sends at most 500 extensions or ring groups of a PBX. The page showed the first 500 as if they were all. */
import type { InternalAxiosRequestConfig } from 'axios';
import { screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { demoIds } from '@/demo/identity';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import PBXDetailPage from '../PBXDetailPage';

vi.setConfig({ testTimeout: 30_000 });
const oldAdapter = api.defaults.adapter;
afterEach(() => { api.defaults.adapter = oldAdapter; });

/** Opens a tab whose list has this many more rows at the server than in the answer. */
async function open(tab: string, more: number) {
  let shown = 0;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const answer = await demoAxiosAdapter(config);
    if (!String(config.url).endsWith(`/voip/pbx/${demoIds.freepbx}/${tab}`)) return answer;
    shown = answer.data.items.length;
    return { ...answer, data: { ...answer.data, total: shown + more } };
  };
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${demoIds.freepbx}/${tab}`, routePath: '/voip/pbx/:id/:tab' });
  await screen.findAllByRole('row');
  await vi.waitFor(() => expect(shown).toBeGreaterThan(0));
  return shown;
}

it.each(['extensions', 'ring-groups'])('the list of %s says that the server has more', async (tab) => {
  const shown = await open(tab, 700);
  expect(await screen.findByText(`Showing ${shown} of ${shown + 700}. Search and counts here cover only the rows shown.`)).toBeInTheDocument();
});

it('says nothing when all are there', async () => {
  await open('extensions', 0);
  expect(screen.queryByText(/Search and counts here cover only/)).toBeNull();
});
