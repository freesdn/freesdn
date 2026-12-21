// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Strict-shape sweep, 2026-12-19 (window.__demoStrict, src/demo/strictShapes.ts): a recording schedule's time
 * blocks have no id in the reply (openapi ScheduleTimeBlock: begin_time, end_time, record_type), but the schedule
 * and holiday panels keyed them by block.id. Against a real camera every block shared the key undefined, so React
 * warned and could mix blocks up when one changed. The demo hid it by sending an id. Here the demo answers are cut
 * to the reply schema, as the backend sends them.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { renderWithProviders } from '@/test-utils';
import RecordingSchedulePanel from '../RecordingSchedulePanel';

const spec = JSON.parse(readFileSync(join(__dirname, '../../../../openapi.json'), 'utf8'));
const CAMERA = 'fc884fe1-d96c-4df0-8e87-8aebdc4a9c2a';
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  api.defaults.adapter = demoAxiosAdapter;
  vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => spec })));
  (window as { __demoStrict?: boolean }).__demoStrict = true;
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  delete (window as { __demoStrict?: boolean }).__demoStrict;
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

it('draws the real reply (blocks without ids) with no key warning', async () => {
  const error = vi.spyOn(console, 'error').mockImplementation(() => {});
  renderWithProviders(<RecordingSchedulePanel cameraId={CAMERA} />);
  expect(await screen.findAllByText(/Mon|Monday/)).not.toHaveLength(0);
  await new Promise((r) => setTimeout(r, 50));
  const keyWarnings = error.mock.calls.filter((c) => String(c[0]).includes('unique "key"'));
  expect(keyWarnings).toEqual([]);
});
