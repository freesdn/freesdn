// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * NVR holidays offer only what reaches the recorder. Both holiday lists had
 * Add, Delete and a mode, and said "saved" after them, but the backend writes
 * only the name, the dates and on or off of the entries the recorder already
 * has: an added holiday was gone and a deleted one back after the next read.
 */
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import HolidaySchedulePanel from '@/components/cameras/HolidaySchedulePanel';
import NVRDetailPage from '../NVRDetailPage';
import { settle, signIn, stubApi } from './camerasApiStub';

const NVR = '3c4d5e6f-1111-4222-8333-444455556666';
const CAMERA = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const holidays = [
  { id: 1, enabled: true, name: 'New Year', mode: 'date', start_month: 1, start_day: 1, end_month: 1, end_day: 1 },
  { id: 2, enabled: true, name: 'Harvest', mode: 'week', start_month: 1, start_day: 1, end_month: 1, end_day: 1 },
];
let stub: ReturnType<typeof stubApi>;

beforeEach(() => {
  signIn();
  stub = stubApi({
    [`/cameras/nvrs/${NVR}`]: { id: NVR, name: 'Main NVR', status: 'online', vendor: 'hikvision', ip_address: '198.51.100.40', port: 80 },
    [`/cameras/nvrs/${NVR}/channels`]: { items: [] },
    [`/cameras/nvrs/${NVR}/holidays`]: { holidays },
    [`/cameras/${CAMERA}/holiday-schedule`]: { enabled: false, days: [] },
  });
});

const places = {
  'NVR page': () => renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${NVR}/holidays`, routePath: '/cameras/nvrs/:id/:tab' }),
  'camera schedule': () => renderWithProviders(<HolidaySchedulePanel cameraId={CAMERA} nvrId={NVR} />),
};

describe.each(Object.entries(places))('Holidays on the %s', (_name, show) => {
  it('has no Add, Delete or mode choice, and says where to do that', async () => {
    show();
    await screen.findByDisplayValue('New Year');
    expect(screen.queryByRole('button', { name: /add/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /delete|remove/i })).toBeNull();
    expect(screen.queryByRole('combobox', { name: 'Mode' })).toBeNull();
    expect(screen.getByText(/FreeSDN cannot add or delete holidays or change their mode/)).toBeInTheDocument();
  });

  it('saves a changed name and leaves the rest as the recorder sent it', async () => {
    show();
    const name = await screen.findByDisplayValue('New Year');
    fireEvent.change(name, { target: { value: 'New Year break' } });
    fireEvent.click(await screen.findByRole('button', { name: 'Save holidays' }));
    await waitFor(() => expect(stub.writes()).toHaveLength(1));
    expect(stub.writes()[0].body).toEqual({ holidays: [{ ...holidays[0], name: 'New Year break' }, holidays[1]] });
  });

  it('shows no dates to edit for a holiday set by week or month: they would not be written', async () => {
    show();
    const row = (await screen.findByDisplayValue('Harvest')).closest('[data-holiday]') as HTMLElement;
    expect(within(row).queryByLabelText(/start|end/i)).toBeNull();
    expect(within(row).getByText('Week')).toBeInTheDocument();
  });
});

// Walk of 2026-12-29: five rows of fields all called "Holiday name", "Start month"... to a screen reader.
it('groups the fields of a holiday under its name on the camera schedule', async () => {
  places['camera schedule']();
  expect(within(await screen.findByRole('group', { name: 'New Year' })).getByLabelText('Start month')).toBeInTheDocument();
  expect(screen.getByRole('group', { name: 'Harvest' })).toBeInTheDocument();
});

it('says to add holidays on the NVR when it has none', async () => {
  stub.answers[`/cameras/nvrs/${NVR}/holidays`] = { holidays: [] };
  places['NVR page']();
  expect(await screen.findByText(/This NVR has no holidays\. Add them on the NVR itself\./)).toBeInTheDocument();
  await settle();
  expect(screen.queryByRole('button', { name: /add/i })).toBeNull();
});
