// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the NVR pages say when the recorder says little (UI walk 2026-12-22): "All good" with a disk in error or no
 * disk at all, disk 1 named "Disk 2", "NVR may be offline" while the read was running, a channel dot with no words,
 * a search cut off at 200 parts without a hint, and "Unknown" for a recorder set to maintenance. Later the same day:
 * a sleeping disk was an issue, a disk without a number got another disk's, an ONVIF recorder's recordings were a table
 * of dashes, and a search that failed or that the recorder does not have ended as "No recordings found".
 */
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { RecordingCalendar } from '@/components/cameras/RecordingCalendar';
import CamerasPage from '../CamerasPage';
import NVRDetailPage from '../NVRDetailPage';
import NVRListPage from '../NVRListPage';
import { Status, settle, signIn, stubApi } from './camerasApiStub';

const ID = '3c4d5e6f-1111-4222-8333-444455556666';
const NVR = { id: ID, name: 'Main NVR', status: 'online', vendor: 'hikvision', ip_address: '198.51.100.40', port: 80 };
const disk = (n: number, more = {}) => ({ id: n, name: '', capacity_mb: 1000, free_mb: 500, status: 'ok', smart_status: null, smart_attributes: [], ...more });
const storage = (...disks: object[]) => ({ total_gb: 1, used_gb: 0.5, free_gb: 0.5, percent_used: 50, disk_count: disks.length, healthy_count: disks.length, unhealthy_count: 0, disks });
let stub: ReturnType<typeof stubApi>;

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  signIn();
  stub = stubApi({
    [`/cameras/nvrs/${ID}`]: NVR,
    [`/cameras/nvrs/${ID}/channels`]: { items: [{ id: 'c1', name: 'Dock', channel_id: 1, status: 'online' }] },
    [`/cameras/nvrs/${ID}/storage`]: storage(disk(1)),
  });
});

const page = (tab: string) => renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${ID}/${tab}`, routePath: '/cameras/nvrs/:id/:tab' });
const healthCard = async () => (await screen.findByText('Disk health')).closest('.p-4') as HTMLElement;

describe('disk health', () => {
  it('a disk in error is an issue, whatever the S.M.A.R.T. count says', async () => {
    stub.answers[`/cameras/nvrs/${ID}/storage`] = storage(disk(1), disk(2, { status: 'error' }));
    page('storage');
    expect(await healthCard()).toHaveTextContent('1 Issue');
    expect(screen.queryByText('All good')).toBeNull();
  });

  it('a disk without a status is not known, and not a fault', async () => {
    stub.answers[`/cameras/nvrs/${ID}/storage`] = storage(disk(1), disk(2, { status: 'unknown' }));
    page('storage');
    const card = await healthCard();
    expect(card).toHaveTextContent('Not known');
    expect(card).toHaveTextContent('The recorder does not say if 1 disk is healthy.');
    expect(card).not.toHaveTextContent(/Issue|good/);
  });

  it('no disks listed is not "All good"', async () => {
    stub.answers[`/cameras/nvrs/${ID}/storage`] = storage();
    page('storage');
    const card = await healthCard();
    expect(card).toHaveTextContent('Not known');
    expect(card).toHaveTextContent('The recorder listed no disks.');
  });

  it('all disks fine is still "All good"', async () => {
    stub.answers[`/cameras/nvrs/${ID}/storage`] = storage(disk(1), disk(2, { smart_status: 'good' }));
    page('storage');
    expect(await healthCard()).toHaveTextContent('All good2 disks healthy');
  });

  // unhealthy_count 1: an older server counts any S.M.A.R.T. word but ok, good and normal as a fault.
  it.each(['idle', 'testing'])('a disk that says "%s" is not at fault, and not known to be healthy', async (word) => {
    stub.answers[`/cameras/nvrs/${ID}/storage`] = { ...storage(disk(1), disk(2, { status: word, smart_status: word })), unhealthy_count: 1 };
    page('storage');
    const card = await healthCard();
    expect(card).toHaveTextContent('Not known');
    expect(card).not.toHaveTextContent(/Issue|good/);
    expect(screen.getByText(word)).toBeInTheDocument();
    expect(screen.getByText('S.M.A.R.T. Unknown')).toBeInTheDocument();
    expect(screen.queryByText(/Critical/)).toBeNull();
  });
});

it('a recorder without storage information says so, with nothing to try again', async () => {
  stub.answers[`/cameras/nvrs/${ID}/storage`] = new Status(501, { error: { code: 501, message: 'This recorder does not offer storage information' } });
  page('storage');
  expect(await screen.findByText('This recorder does not offer storage information.')).toBeInTheDocument();
  expect(screen.queryByRole('alert')).toBeNull();
  expect(screen.queryByRole('button', { name: /refresh|try again|retry/i })).toBeNull();
});

describe('what an ONVIF recorder does not have is not a failure', () => {
  const lacks = (what: string) => new Status(501, { error: { code: 501, message: `This recorder does not offer ${what}` } });

  it.each([['ch-status', 'channel-status'], ['holidays', 'holidays']])('%s', async (tab, path) => {
    stub.answers[`/cameras/nvrs/${ID}/${path}`] = lacks(path);
    page(tab);
    expect(await screen.findByText('This recorder does not offer this feature.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /try again|retry/i })).toBeNull();
  });

  it('the channel cards say that they show the last sync', async () => {
    stub.answers[`/cameras/nvrs/${ID}/channel-status`] = lacks('a channel status');
    page('channels');
    expect(await screen.findByText(/cards show the status of the last sync/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /try again|retry/i })).toBeNull();
  });
});

it('a disk has the number the recorder gives it', async () => {
  // Without a number: null, or 0 from an older server. Its place in the list is another disk's number here.
  const errors = vi.spyOn(console, 'error').mockImplementation(() => {});
  stub.answers[`/cameras/nvrs/${ID}/storage`] = storage(disk(1), disk(null as unknown as number), disk(3), disk(0));
  page('storage');
  expect(await screen.findByText('Disk 1')).toBeInTheDocument();
  expect(screen.getAllByText('Disk 3')).toHaveLength(1);
  expect(screen.getAllByText('Disk without a number')).toHaveLength(2);
  expect(screen.queryByText('Disk 2')).toBeNull();
  expect(screen.queryByText('Disk 4')).toBeNull();
  expect(screen.queryByText(/HDD #(2|4)/)).toBeNull();
  expect(errors.mock.calls.filter((c) => /same key/.test(String(c[0])))).toEqual([]);
  errors.mockRestore();
});

describe('what an ONVIF recorder lists', () => {
  const recording = (more: object) => ({ recording_token: 'rec-1', source_id: 'http://camera/1', name: 'Gate', ...more });
  const row = async () => (await screen.findByText('rec-1')).closest('tr') as HTMLElement;

  it('its recordings, by name and with their tracks', async () => {
    const tracks = [{ token: 'v0', track_type: 'Video', description: '' }, { token: 'a0', track_type: 'Audio', description: '' }];
    stub.answers[`/cameras/nvrs/${ID}/recording-status`] = { data: [recording({ tracks })] };
    page('overview');
    const cells = within(await row()).getAllByRole('cell').map((c) => c.textContent);
    expect(cells).toEqual(['rec-1', 'Gate', 'http://camera/1', 'Video, Audio']);
    expect(screen.getByText('Recordings on the recorder (1)')).toBeInTheDocument();
    expect(screen.queryByText(/Recording tracks/)).toBeNull();
  });

  it('a track by its own name when its kind did not come', async () => {
    stub.answers[`/cameras/nvrs/${ID}/recording-status`] = { data: [recording({ name: '', tracks: [{ token: 'v0', track_type: '', description: '' }] })] };
    page('overview');
    expect(within(await row()).getAllByRole('cell').map((c) => c.textContent)).toEqual(['rec-1', '-', 'http://camera/1', 'v0']);
  });

  it('a Hikvision track list stays as it was', async () => {
    stub.answers[`/cameras/nvrs/${ID}/recording-status`] = { data: [{ id: '101', channel: 1, stream: 'main', codec: 'H.265', enabled: true }] };
    page('overview');
    expect(await screen.findByText('Recording tracks (1)')).toBeInTheDocument();
    expect(screen.queryByText(/Recordings on the recorder/)).toBeNull();
  });
});

it('storage that is still being read is not "unavailable"', async () => {
  let answer: (v: unknown) => void = () => {};
  stub.answers[`/cameras/nvrs/${ID}/storage`] = () => new Promise((r) => { answer = r; });
  page('storage');
  expect(await screen.findByText('Reading the disks…')).toBeInTheDocument();
  expect(screen.queryByText(/NVR may be offline/)).toBeNull();
  answer(storage(disk(1)));
  expect(await screen.findByText('Disk 1')).toBeInTheDocument();
});

it('each channel says whether it is online, not only by colour', async () => {
  stub.answers[`/cameras/nvrs/${ID}/channel-status`] = { channels: [{ id: 1, name: 'Dock', online: true }, { id: 2, name: 'Yard', online: false }] };
  page('ch-status');
  const card = (await screen.findByText('Yard')).closest('.p-3') as HTMLElement;
  expect(within(card).getByRole('img', { name: 'Offline' })).toBeInTheDocument();
  expect(within(screen.getByText('Dock').closest('.p-3') as HTMLElement).getByRole('img', { name: 'Online' })).toBeInTheDocument();
});

describe('a recording search without an answer', () => {
  const SEARCH = `POST /cameras/nvrs/${ID}/recordings/search`;
  const search = async () => {
    fireEvent.click(await screen.findByRole('button', { name: /Recording search, segments/ }));
    fireEvent.click(await screen.findByRole('button', { name: 'Search' }));
  };

  it('a recorder without this search says so, not "Search failed" or "No recordings"', async () => {
    stub.answers[SEARCH] = new Status(501, { error: { code: 501, message: 'This recorder does not offer a recording search by channel and time' } });
    page('playback');
    await search();
    expect(await screen.findByText('This recorder has no recording search by channel and time.')).toBeInTheDocument();
    expect(screen.queryByText(/Search failed|Recording segments/)).toBeNull();
  });

  it('a search that fails after one that worked leaves no empty list', async () => {
    stub.answers[SEARCH] = { data: { recordings: [{ start_time: '2026-12-01T00:00:00Z', end_time: '2026-12-01T00:01:00Z' }] } };
    page('playback');
    await search();
    expect(await screen.findByText('Recording segments (1)')).toBeInTheDocument();
    stub.answers[SEARCH] = new Status(502, { error: { code: 502, message: 'The recorder did not answer the search.' } });
    fireEvent.click(screen.getByRole('button', { name: 'Search' }));
    expect(await screen.findByText('The recorder did not answer the search.')).toBeInTheDocument();
    expect(screen.queryByText(/Recording segments/)).toBeNull();
  });

  it('the calendar of a camera whose recordings cannot be searched says why no day is marked', async () => {
    stub.answers['/cameras/c1/timeline'] = { supported: false, segments: [] };
    render(
      <QueryClientProvider client={new QueryClient()}>
        <RecordingCalendar cameraId="c1" value={new Date(2026, 11, 20)} onPick={() => {}} />
      </QueryClientProvider>,
    );
    fireEvent.click(screen.getByRole('button'));
    expect(await screen.findByText(/cannot be searched, so no day has a mark/)).toBeInTheDocument();
  });
});

describe('the port of the recorder', () => {
  const edit = async () => {
    page('overview');
    fireEvent.click(await screen.findByRole('button', { name: 'Settings' }));
    return screen.findByRole('dialog');
  };

  it('asks for the password with a new port: the server refuses the change without it', async () => {
    const dialog = await edit();
    expect(within(dialog).queryByLabelText('NVR password')).toBeNull();
    const port = within(dialog).getByLabelText('Web port');
    fireEvent.change(port, { target: { value: '8080' } });
    fireEvent.blur(port);
    const save = within(dialog).getByRole('button', { name: /Save/ });
    const password = await within(dialog).findByLabelText('NVR password');
    expect(save).toBeDisabled();
    fireEvent.change(password, { target: { value: 'not-a-real-one' } });
    fireEvent.click(save);
    await waitFor(() => expect(stub.writes()).toHaveLength(1));
    expect(stub.writes()[0]).toMatchObject({ method: 'PATCH', body: { port: 8080, password: 'not-a-real-one' } });
  });

  it('sends no password with another change', async () => {
    const dialog = await edit();
    fireEvent.change(within(dialog).getByLabelText('Name'), { target: { value: 'Main recorder' } });
    fireEvent.click(within(dialog).getByRole('button', { name: /Save/ }));
    await waitFor(() => expect(stub.writes()).toHaveLength(1));
    expect(stub.writes()[0].body).toEqual({ name: 'Main recorder', port: 80, description: '' });
  });
});

describe('a recording search that came back full', () => {
  const part = (i: number) => ({ start: new Date(Date.UTC(2026, 11, 1, 0, i)).toISOString(), end: new Date(Date.UTC(2026, 11, 1, 0, i, 30)).toISOString() });

  it.each([[200, true], [199, false]])('NVR search with %i parts', async (n, full) => {
    stub.answers[`POST /cameras/nvrs/${ID}/recordings/search`] = { data: { recordings: Array.from({ length: n as number }, (_, i) => ({ start_time: part(i).start, end_time: part(i).end })) } };
    page('playback');
    fireEvent.click(await screen.findByRole('button', { name: /Recording search, segments/ }));
    fireEvent.click(await screen.findByRole('button', { name: 'Search' }));
    expect(await screen.findByText(`Recording segments (${n})`)).toBeInTheDocument();
    expect(!!screen.queryByText(/The search stops at 200 parts/)).toBe(full);
  });

  it('calendar', async () => {
    stub.answers['/cameras/c1/timeline'] = { supported: true, segments: Array.from({ length: 500 }, (_, i) => part(i)) };
    render(
      <QueryClientProvider client={new QueryClient()}>
        <RecordingCalendar cameraId="c1" value={new Date(2026, 11, 20)} onPick={() => {}} />
      </QueryClientProvider>,
    );
    fireEvent.click(screen.getByRole('button'));
    expect(await screen.findByText(/Only the first 500 recordings of this month were read/)).toBeInTheDocument();
  });
});

describe('maintenance has a name', () => {
  beforeEach(() => {
    stub.answers[`/cameras/nvrs/${ID}`] = { ...NVR, status: 'maintenance' };
    stub.answers['/cameras/nvrs/'] = { items: [{ ...NVR, status: 'maintenance' }], total: 1 };
    stub.answers['/cameras'] = { items: [{ id: 'c1', name: 'Dock', status: 'maintenance', vendor: 'hikvision' }], total: 1 };
  });
  it.each([
    ['NVR page', () => page('overview'), 'Main NVR'],
    ['NVR list', () => renderWithProviders(<NVRListPage />, { initialPath: '/cameras/nvrs', routePath: '/cameras/nvrs' }), 'Main NVR'],
    ['cameras page', () => renderWithProviders(<CamerasPage />, { initialPath: '/cameras', routePath: '/cameras' }), 'Dock'],
  ])('%s', async (_name, show, name) => {
    show();
    await screen.findAllByText(name);
    await waitFor(() => expect(screen.getAllByText('Maintenance').length).toBeGreaterThan(0));
    await settle();
  });
});

// The reader's local time beside the recorder's own zone read like a clock that is hours wrong.
it('shows the clock of the recorder with its own offset', async () => {
  stub.answers[`/cameras/nvrs/${ID}/system-info`] = { data: { time: { device_time: '2026-12-08T09:30:00+08:00', time_mode: 'NTP', time_zone: 'CST-8:00:00', clock_offset_s: 0 } } };
  page('overview');
  expect(await screen.findByText('Dec 8, 2026, 9:30:00 AM (UTC+08:00)')).toBeInTheDocument();
});
