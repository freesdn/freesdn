// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Walk of 2026-12-29. A camera that reports no motion sensitivity (the server answers null) showed an empty value over
 * a slider at the lowest level, as if that were its setting. And a save ended in a green mark without a word: a screen
 * reader heard nothing at all.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { cleanup, fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import DetectionConfigPanel from '../DetectionConfigPanel';

const CAMERA_ID = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const oldAdapter = api.defaults.adapter;
let level: number | null;
let puts: Record<string, unknown>[];

beforeEach(() => {
  level = null;
  puts = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.method === 'put') puts.push(JSON.parse(String(config.data)));
    let data: unknown = {};
    if (config.url?.endsWith('/smart-capabilities')) data = { motion_detection: true };
    if (config.url?.endsWith('/motion-detection')) data = { enabled: true, sensitivity_level: level, grid_map: '' };
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});
afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('says that a camera reports no sensitivity, and a save leaves it as it is', async () => {
  renderWithProviders(<DetectionConfigPanel cameraId={CAMERA_ID} vendor="hikvision" />);
  const toggle = await screen.findByRole('switch', { name: 'Enable motion detection' });
  expect(screen.getByText('Not reported')).toBeInTheDocument();
  expect(screen.queryByRole('slider')).not.toBeInTheDocument();
  fireEvent.click(toggle);
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(puts).toHaveLength(1));
  expect(puts[0]).toMatchObject({ enabled: false, sensitivity_level: null });
});

it('offers the slider for a level that is reported, and says when it is saved', async () => {
  level = 50;
  renderWithProviders(<DetectionConfigPanel cameraId={CAMERA_ID} vendor="hikvision" />);
  fireEvent.keyDown(await screen.findByRole('slider', { name: 'Sensitivity' }), { key: 'ArrowRight' });
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(screen.getAllByRole('status').some((s) => s.textContent?.trim() === 'Saved')).toBe(true));
  expect(puts[0]).toMatchObject({ sensitivity_level: 51 });
});
