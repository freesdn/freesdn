// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The recorder's track list numbers its channels like the Channels tab. Hikvision answers a track's own ID in the
 * channel field too, so channel 2 read as 201 and 202.
 */
import { screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoMediaIds } from '@/demo/fixtures';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import NVRDetailPage from '../NVRDetailPage';

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('gives the channel number, the stream, and whether the track is on', async () => {
  renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${demoMediaIds.nvrHq}`, routePath: '/cameras/nvrs/:id/:tab?' });
  const cells = async (track: string) =>
    within((await screen.findByRole('cell', { name: track }, { timeout: 10_000 })).closest('tr')!).getAllByRole('cell').map((c) => c.textContent);
  expect((await cells('201')).slice(0, 3)).toEqual(['201', '2', 'Main']);
  expect((await cells('202')).slice(0, 3)).toEqual(['202', '2', 'Sub']);
  expect((await cells('101'))[6]).toBe('Yes');
}, 20_000);
