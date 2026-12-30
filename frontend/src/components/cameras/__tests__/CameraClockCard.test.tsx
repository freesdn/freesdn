// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The camera clock card (GET/PUT /cameras/{id}/time/ntp): it shows the camera's own clock settings, sends the NTP
 * server only when it is a usable one, and leaves the write to someone who may manage cameras.
 */
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { useAuthStore } from '@/stores/authStore';

const { getNtp, setNtp } = vi.hoisted(() => ({ getNtp: vi.fn(), setNtp: vi.fn() }));

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, camerasApi: { ...actual.camerasApi, getNtp, setNtp } };
});

import { CameraClockCard, ntpServerProblem } from '../CameraClockCard';

const reading = {
  time_mode: 'manual',
  time_zone: 'CST-8:00:00',
  device_time: '2026-12-08T09:30:00+08:00',
  server: '192.0.2.10',
  port: 123,
  interval_minutes: 30,
};

const original = useAuthStore.getState().hasPermission;

beforeEach(() => {
  getNtp.mockReset().mockResolvedValue({ data: reading });
  setNtp.mockReset().mockResolvedValue({ data: { ...reading, time_mode: 'NTP' } });
  useAuthStore.setState({ hasPermission: () => true });
});

afterEach(() => {
  useAuthStore.setState({ hasPermission: original });
});

describe('CameraClockCard', () => {
  it("shows the camera's clock as the camera reports it and starts the form from it", async () => {
    renderWithProviders(<CameraClockCard cameraId="cam-1" />);
    // Its own 9:30, not the reader's local time: beside CST-8 that looked like a clock that is hours wrong.
    expect(await screen.findByText('Dec 8, 2026, 9:30:00 AM (UTC+08:00)')).toBeInTheDocument();
    expect(screen.getByText('CST-8:00:00')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText('NTP server')).toHaveValue('192.0.2.10'));
    expect(screen.getByLabelText('Sync every (minutes)')).toHaveValue('30');
  });

  it('sends the server, port and interval, trimmed', async () => {
    renderWithProviders(<CameraClockCard cameraId="cam-1" />);
    await screen.findByText('CST-8:00:00');
    fireEvent.change(screen.getByLabelText('NTP server'), { target: { value: ' ntp.example.com ' } });
    fireEvent.click(screen.getByRole('button', { name: 'Use this NTP server' }));
    await waitFor(() =>
      expect(setNtp).toHaveBeenCalledWith('cam-1', { server: 'ntp.example.com', port: 123, interval_minutes: 30 }),
    );
    expect(await screen.findByText('The camera now uses this server.')).toBeInTheDocument();
  });

  it('does not send a server with spaces or an interval out of range', async () => {
    renderWithProviders(<CameraClockCard cameraId="cam-1" />);
    await screen.findByText('CST-8:00:00');
    fireEvent.change(screen.getByLabelText('NTP server'), { target: { value: 'ntp example' } });
    fireEvent.click(screen.getByRole('button', { name: 'Use this NTP server' }));
    expect(await screen.findByText(/with no spaces/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('NTP server'), { target: { value: '198.51.100.5' } });
    fireEvent.change(screen.getByLabelText('Sync every (minutes)'), { target: { value: '20000' } });
    fireEvent.click(screen.getByRole('button', { name: 'Use this NTP server' }));
    expect(await screen.findByText(/1 to 10080 minutes/)).toBeInTheDocument();
    expect(setNtp).not.toHaveBeenCalled();
  });

  it('leaves the write disabled for someone who cannot manage cameras', async () => {
    useAuthStore.setState({ hasPermission: () => false });
    renderWithProviders(<CameraClockCard cameraId="cam-1" />);
    await screen.findByText('CST-8:00:00');
    expect(screen.getByRole('button', { name: 'Use this NTP server' })).toBeDisabled();
    expect(screen.getByLabelText('NTP server')).toBeDisabled();
  });

  it('says why when the camera refuses', async () => {
    setNtp.mockRejectedValue({ response: { status: 502, data: { detail: 'The camera did not read back the new server' } } });
    renderWithProviders(<CameraClockCard cameraId="cam-1" />);
    await screen.findByText('CST-8:00:00');
    fireEvent.click(screen.getByRole('button', { name: 'Use this NTP server' }));
    expect(await screen.findByText(/did not read back/)).toBeInTheDocument();
  });

  it('checks the server field the way the backend accepts it', () => {
    expect(ntpServerProblem('ntp.example.com')).toBe(false);
    expect(ntpServerProblem('2001:db8::1')).toBe(false);
    expect(ntpServerProblem('')).toBe(true);
    expect(ntpServerProblem('a b')).toBe(true);
    expect(ntpServerProblem('x'.repeat(254))).toBe(true);
  });
});
