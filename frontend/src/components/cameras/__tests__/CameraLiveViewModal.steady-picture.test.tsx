// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The live view on its last way of showing a picture (MJPEG): the pages give it the camera as a new object at each of
 * their renders, and every one of them asked for a new stream address and began the picture again.
 */
import type { AxiosResponse } from 'axios';
import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { CameraLiveViewModal } from '../CameraLiveViewModal';

const camera = { id: '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69', name: 'Dock', status: 'online' as const, vendor: 'onvif', has_ptz: false, has_audio: false };
const oldAdapter = api.defaults.adapter;
let tokens = 0;
beforeEach(() => {
  tokens = 0;
  api.defaults.adapter = async (config) => {
    if (String(config.url).includes('stream-token') || String(config.url).includes('stream/token')) tokens += 1;
    return { config, data: { token: `t-${tokens}` }, status: 200, statusText: '', headers: {} } as AxiosResponse;
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('keeps its picture when the page behind it renders again', async () => {
  const view = renderWithProviders(<CameraLiveViewModal camera={camera} open onOpenChange={() => {}} />);
  // The two kinds of video fail, one after the other: the picture (MJPEG) is what is left.
  await waitFor(() => {
    const video = document.querySelector('video');
    if (video) fireEvent.error(video);
    expect(screen.getByRole('img', { name: 'Dock' })).toHaveAttribute('src', expect.stringContaining('token=t-1'));
  });
  for (let i = 0; i < 3; i += 1) {
    view.rerender(<CameraLiveViewModal camera={{ ...camera }} open onOpenChange={() => {}} />);
    await act(async () => { await Promise.resolve(); });
  }
  expect(tokens).toBe(1);
  expect(screen.getByRole('img', { name: 'Dock' })).toHaveAttribute('src', expect.stringContaining('token=t-1'));
});
