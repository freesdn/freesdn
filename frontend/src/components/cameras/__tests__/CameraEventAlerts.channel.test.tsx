// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** An event without a recorder channel had a line "Ch -" of its own. */
import { screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoCameraId } from '@/demo/identity';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { EventFeedPanel } from '../CameraEventAlerts';

const oldAdapter = api.defaults.adapter;
let channel: number | null = null;
beforeEach(() => {
  api.defaults.adapter = async (config) => {
    const res = await demoAxiosAdapter(config);
    if (!/events/.test(config.url ?? '') || !Array.isArray(res.data?.items)) return res;
    return { ...res, data: { ...res.data, items: res.data.items.map((e: object) => ({ ...e, metadata_json: channel === null ? {} : { channel_id: channel } })) } };
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

it.each([[null, 0], [3, 1]])('channel %s', async (value, lines) => {
  channel = value;
  renderWithProviders(<EventFeedPanel cameraId={demoCameraId('cam-front-door')} />);
  await screen.findAllByText('Motion');
  expect(screen.queryAllByText(/^(Ch|Channel) /).length > 0).toBe(lines > 0);
});
