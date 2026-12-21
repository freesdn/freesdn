// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Since ffef2d6a2 a camera feature the camera does not offer is a 501 with the camera's reason (the lab cameras
 * answer invalidOperation, notSupport, RequestUrlNotFound). The panels showed it as a red failure with a Retry, and
 * the holiday panel showed a failed NVR holiday read as an empty list to fill in, which a Save would have written
 * over the NVR's holidays. A 501 is now a plain "not offered" note; any other failure is an error, never a form.
 * WDR has a mode since the same commit (open, close, auto); a save sends it only when the user changed it.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { AxiosError, AxiosHeaders } from 'axios';
import { cleanup, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import DetectionConfigPanel from '../DetectionConfigPanel';
import RecordingSchedulePanel from '../RecordingSchedulePanel';
import HolidaySchedulePanel from '../HolidaySchedulePanel';
import { changedImageSettings } from '@/pages/cameras/imageLevels';
import type { ImageSettingsResponse } from '@/lib/api/cameras';

const CAMERA = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const NVR = '5b1f0e2a-3c4d-4e5f-8a9b-0c1d2e3f4a5b';
const oldAdapter = api.defaults.adapter;
let answers: Record<string, { status: number; data: unknown }> = {};

function fail(config: InternalAxiosRequestConfig, status: number, data: unknown): never {
  const response = { config, data, status, statusText: String(status), headers: new AxiosHeaders() } as AxiosResponse;
  throw new AxiosError(`Request failed with status code ${status}`, 'ERR_BAD_RESPONSE', config, {}, response);
}

const notOffered = (what: string, reason: string) => ({
  status: 501,
  data: { error: { code: 501, message: `This camera does not offer ${what} (${reason})` } },
});

beforeEach(() => {
  answers = {};
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const tail = Object.keys(answers).find((k) => config.url?.endsWith(k));
    const answer = tail ? answers[tail] : { status: 200, data: {} };
    if (answer.status >= 400) fail(config, answer.status, answer.data);
    return { config, data: answer.data, status: answer.status, statusText: 'OK', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

describe('a feature the camera does not offer', () => {
  it('detection: a note with the camera reason, no error and no retry', async () => {
    answers = {
      '/smart-capabilities': { status: 200, data: { motion_detection: true } },
      '/motion-detection': notOffered('motion detection', 'notSupport'),
    };
    renderWithProviders(<DetectionConfigPanel cameraId={CAMERA} vendor="hikvision" />);
    expect(await screen.findByText('This camera does not offer this feature.')).toBeInTheDocument();
    expect(screen.getByText('This camera does not offer motion detection (notSupport)')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /retry/i })).not.toBeInTheDocument();
  });

  it('recording schedule: a note, not "Failed to load"', async () => {
    answers = { '/recording-schedule': notOffered('a recording schedule', 'invalidOperation') };
    renderWithProviders(<RecordingSchedulePanel cameraId={CAMERA} />);
    expect(await screen.findByText('This camera does not offer this feature.')).toBeInTheDocument();
    expect(screen.queryByText(/Failed to load recording schedule/)).not.toBeInTheDocument();
  });

  it('recording schedule: another failure is still an error', async () => {
    answers = { '/recording-schedule': { status: 502, data: { error: { code: 502, message: 'NVR did not answer' } } } };
    renderWithProviders(<RecordingSchedulePanel cameraId={CAMERA} />);
    expect(await screen.findByText(/Failed to load recording schedule/)).toBeInTheDocument();
    expect(screen.queryByText('This camera does not offer this feature.')).not.toBeInTheDocument();
  });

  it('holiday schedule: a note', async () => {
    answers = {
      '/holiday-schedule': notOffered('holiday schedule', 'RequestUrlNotFound'),
      '/holidays': notOffered('holidays', 'RequestUrlNotFound'),
    };
    renderWithProviders(<HolidaySchedulePanel cameraId={CAMERA} nvrId={NVR} />);
    expect(await screen.findAllByText('This camera does not offer this feature.')).toHaveLength(2);
  });

  it('a failed NVR holiday read is an error, not an empty list to save over', async () => {
    answers = {
      '/holiday-schedule': { status: 200, data: { enabled: false, days: [] } },
      '/holidays': { status: 502, data: { error: { code: 502, message: 'NVR did not answer' } } },
    };
    renderWithProviders(<HolidaySchedulePanel cameraId={CAMERA} nvrId={NVR} />);
    expect(await screen.findByText(/NVR did not answer/)).toBeInTheDocument();
    expect(screen.queryByText(/Define up to 32 holidays/)).not.toBeInTheDocument();
  });
});

describe('WDR mode on save', () => {
  const server = { brightness: 50, wdr_mode: 'close', wdr_enabled: false } as ImageSettingsResponse;

  it('sends the mode only when it changed', () => {
    expect(changedImageSettings({ ...server }, server)).toEqual({});
    expect(changedImageSettings({ ...server, wdr_mode: 'auto' }, server)).toEqual({ wdr_mode: 'auto' });
    expect(changedImageSettings({ ...server, brightness: 60, wdr_mode: 'open' }, server)).toEqual({ brightness: 60, wdr_mode: 'open' });
  });

  it('never sends a mode the camera does not report', () => {
    const none = { brightness: 50, wdr_mode: null } as ImageSettingsResponse;
    expect(changedImageSettings({ ...none }, none)).toEqual({});
  });
});
