// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A schedule switched off and saved showed as on again next to "saved", until the camera was read once more, and for
 * good when that read failed. The answer of the save is the schedule as the camera now has it.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import HolidaySchedulePanel from '../HolidaySchedulePanel';
import RecordingSchedulePanel from '../RecordingSchedulePanel';

const CAMERA = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const oldAdapter = api.defaults.adapter;
let saved = false;
beforeEach(() => {
  saved = false;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const reply = (status: number, data: unknown) => ({ config, data, status, statusText: '', headers: {} }) as AxiosResponse;
    if (config.method === 'put') {
      saved = true;
      return reply(200, { supported: true, enabled: JSON.parse(String(config.data)).enabled, days: [] });
    }
    if (saved) throw new AxiosError('x', 'ERR', config, {}, reply(502, { detail: 'The camera did not answer.' }));
    return reply(200, { supported: true, enabled: true, days: [] });
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

it.each([
  ['recording schedule', <RecordingSchedulePanel key="r" cameraId={CAMERA} />, 'Enable recording schedule', 'Schedule saved successfully.'],
  ['holiday recording schedule', <HolidaySchedulePanel key="h" cameraId={CAMERA} />, 'Enable holiday recording schedule', 'Holiday schedule saved.'],
])('%s: stays as saved, and "saved" goes with the next change', async (_name, panel, label, done) => {
  const user = userEvent.setup();
  renderWithProviders(panel);
  const toggle = await screen.findByRole('switch', { name: label });
  expect(toggle).toBeChecked();
  await user.click(toggle);
  await user.click(screen.getByRole('button', { name: /^Save/ }));
  // Announced too, not only drawn.
  expect((await screen.findByText(done)).closest('[role="status"]')).not.toBeNull();
  await waitFor(() => expect(screen.getByRole('switch', { name: label })).toBeEnabled());
  expect(screen.getByRole('switch', { name: label })).not.toBeChecked();
  await user.click(screen.getByRole('switch', { name: label }));
  expect(screen.queryByText(done)).toBeNull();
});
