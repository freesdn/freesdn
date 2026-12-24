// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The cameras page (UI walk 2026-12-22): an online camera without a reading was marked "Degraded", the cards counted
 * the filtered page and called it "All registered", and other people's shared views offered a Delete the server
 * refuses. In the add dialog, Escape in the new site field closed the whole dialog and dropped what was typed.
 */
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { AddDeviceDialog } from '@/components/cameras/AddDeviceDialog';
import DetectionConfigPanel from '@/components/cameras/DetectionConfigPanel';
import { useSiteStore } from '@/stores/siteStore';
import CamerasPage from '../CamerasPage';
import { settle, signIn, Status, stubApi } from './camerasApiStub';

const cam = (id: string, name: string, more = {}) => ({ id, name, status: 'online', vendor: 'hikvision', site_id: 's1', ...more });
let stub: ReturnType<typeof stubApi>;

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  signIn();
  useSiteStore.setState({ selectedSiteId: 's1' });
  stub = stubApi({
    '/cameras': { items: [cam('c1', 'Dock'), cam('c2', 'Yard'), cam('c3', 'Gate'), cam('c4', 'Roof', { status: 'offline' })], total: 4 },
    '/cameras/recording-templates/': [],
    '/cameras/stats': { total: 40, online: 31, offline: 6, recording: null, error: 3 },
    '/cameras/c1/health': { is_online: true, frame_rate: 25, bitrate_kbps: 3072 },
    '/cameras/c2/health': { is_online: true, frame_rate: 4, bitrate_kbps: 100 },
    '/cameras/c3/health': { is_online: true, frame_rate: null, bitrate_kbps: null },
    '/cameras/health/fleet-summary': { total_cameras: 40, online_cameras: 31, offline_cameras: 9, avg_bitrate_kbps: 3827.4, total_bandwidth_mbps: 80 },
  });
});

const page = (path: string) => renderWithProviders(<CamerasPage />, { initialPath: path, routePath: '/cameras' });

describe('fleet health', () => {
  it('a camera without a reading is "No reading", not "Degraded"', async () => {
    page('/cameras?view=health');
    const row = async (name: string) => (await screen.findByTitle(name)).parentElement as HTMLElement;
    await waitFor(async () => expect(within(await row('Dock')).getByRole('img', { name: 'Healthy' })).toBeInTheDocument());
    expect(within(await row('Yard')).getByRole('img', { name: 'Degraded' })).toBeInTheDocument();
    expect(within(await row('Gate')).getByRole('img', { name: 'No reading' })).toBeInTheDocument();
    expect(within(await row('Roof')).getByRole('img', { name: 'Offline' })).toBeInTheDocument();
  });

  it('writes the average bitrate like the rows do', async () => {
    page('/cameras?view=health');
    expect(await screen.findByText('3,827 kbps')).toBeInTheDocument();
  });
});

describe('cards and header', () => {
  const card = (title: string) => screen.getAllByText(title).map((e) => e.closest('.p-4, .p-5, .p-6') as HTMLElement).find(Boolean) as HTMLElement;

  it('count every camera of the site, whatever is filtered', async () => {
    page('/cameras?status=offline');
    expect(await screen.findByText('40 cameras · 31 online')).toBeInTheDocument();
    expect(screen.getByText('78% reachable')).toBeInTheDocument();
    expect(screen.getByText('6 offline · 3 errors')).toBeInTheDocument();
    expect(card('Total cameras')).toHaveTextContent('40');
    expect(stub.sent.find((s) => s.url === '/cameras/stats')?.params).toEqual({ site_id: 's1' });
  });

  it('say so when the counts could not be read', async () => {
    stub.answers['/cameras/stats'] = new Status(500, { detail: 'no' });
    page('/cameras');
    expect((await screen.findAllByText('Dock')).length).toBeGreaterThan(0);
    await waitFor(() => expect(screen.getAllByText('Could not be read')).toHaveLength(4));
  });
});

it('only your own saved views can be deleted', async () => {
  stub.answers['/cameras/views/'] = { items: [
    { id: 'v1', name: 'Mine', layout: '2x2', camera_ids: [], is_owner: true, is_shared: false },
    { id: 'v2', name: 'Theirs', layout: '2x2', camera_ids: [], is_owner: false, is_shared: true },
  ] };
  page('/cameras');
  fireEvent.pointerDown(await screen.findByRole('button', { name: 'Views' }), { button: 0, ctrlKey: false, pointerType: 'mouse' });
  expect(await screen.findByText('Theirs')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: /Mine/ })).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /Theirs/ })).toBeNull();
});

it('Escape in the new site field leaves only that field', async () => {
  const onOpenChange = vi.fn();
  renderWithProviders(<AddDeviceDialog open onOpenChange={onOpenChange} />);
  fireEvent.mouseDown(screen.getByRole('tab', { name: /[Mm]anual/ }), { button: 0 });
  fireEvent.click((await screen.findAllByRole('button', { name: 'Quick-create a new site' }))[0]);
  const field = await screen.findByPlaceholderText(/site name/i);
  fireEvent.keyDown(field, { key: 'Escape', bubbles: true });
  await settle();
  expect(onOpenChange).not.toHaveBeenCalled();
  expect(screen.getByRole('dialog')).toBeInTheDocument();
  expect(screen.queryByPlaceholderText(/site name/i)).toBeNull();
  // The next Escape closes the dialog as before.
  fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape', bubbles: true });
  await settle();
  expect(onOpenChange).toHaveBeenCalledWith(false);
});

it.each([['any', 'Both directions'], ['both', 'Both directions'], ['left-right', 'Left to right'], ['B-A', 'B to A'], ['strange', 'strange']])('a line rule with direction %s reads "%s"', async (direction, words) => {
  stub.answers['/cameras/c1/line-crossing'] = { enabled: true, rules: [{ id: 1, enabled: true, sensitivity: 50, direction, coordinates: [{ x: 0, y: 0 }, { x: 5000, y: 5000 }] }] };
  stub.answers['/cameras/c1/smart-capabilities'] = { line_crossing: true };
  renderWithProviders(<DetectionConfigPanel cameraId="c1" vendor="hikvision" />);
  fireEvent.mouseDown(await screen.findByRole('tab', { name: /Line crossing/ }), { button: 0 });
  expect(await screen.findByText(words)).toBeInTheDocument();
});
