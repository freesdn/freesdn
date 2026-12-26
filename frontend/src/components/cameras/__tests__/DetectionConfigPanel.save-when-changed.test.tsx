// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until 2026-12-08 every Save on the camera Detection panel (motion, line crossing, intrusion, privacy masks, face)
 * was enabled with nothing changed and rewrote the camera's settings as they were. Save now waits for a change,
 * as the gateway edit dialogs do.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { cleanup, fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import DetectionConfigPanel from '../DetectionConfigPanel';

const CAMERA_ID = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const oldAdapter = api.defaults.adapter;
const puts: string[] = [];

beforeEach(() => {
  puts.length = 0;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.method === 'put') puts.push(String(config.url));
    let data: unknown = {};
    if (config.url?.endsWith('/smart-capabilities')) data = { motion_detection: true };
    if (config.url?.endsWith('/motion-detection')) data = { enabled: true, sensitivity_level: 50, grid_map: '' };
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('motion detection Save waits for a change', async () => {
  renderWithProviders(<DetectionConfigPanel cameraId={CAMERA_ID} vendor="hikvision" />);
  const toggle = await screen.findByRole('switch', { name: 'Enable motion detection' });
  const save = screen.getByRole('button', { name: 'Save' });
  expect(save).toBeDisabled();
  fireEvent.click(toggle);
  expect(save).toBeEnabled();
  fireEvent.click(save);
  await waitFor(() => expect(puts).toEqual([`/cameras/${CAMERA_ID}/motion-detection`]));
});

it('every detection tab gates Save the same way', () => {
  const src = readFileSync(join(__dirname, '..', 'DetectionConfigPanel.tsx'), 'utf8');
  expect(src.match(/disabled=\{!mayManage \|\| saveStatus === 'saving' \|\| unchangedFrom\(data, config\)\}/g)).toHaveLength(5);
});
