// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Events for an account with another level at each site: the server marks only those of sites the account may change
 * and leaves the others out without a word. Both lists offered them all and then said that all were marked.
 */
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import { signInAs } from '@/pages/voip/__tests__/viewOnly';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import CameraEventsPage from '../CameraEventsPage';
import CamerasPage from '../CamerasPage';
import { stubApi } from './camerasApiStub';

const camera = (id: string, name: string, site: string) => ({
  id, name, site_id: site, status: 'online', vendor: 'hikvision', ip_address: '198.51.100.7',
});
const DOOR = camera('11111111-0000-4000-8000-000000000001', 'Front door', 'site-a');
const YARD = camera('11111111-0000-4000-8000-000000000002', 'Yard', 'site-b');
const event = (n: number, camera_id: string) => ({
  id: `ev-${n}`, camera_id, event_type: 'motion', description: `Event ${n}`, timestamp: '2026-12-22T08:00:00Z',
  is_acknowledged: false, metadata_json: {},
});

let stub: ReturnType<typeof stubApi>;
beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  signInAs('site_admin', ['cameras.*']);
  useAuthStore.setState({ user: { ...useAuthStore.getState().user!, site_access: { 'site-a': 'write', 'site-b': 'read' } } });
  stub = stubApi({
    '/cameras': { items: [DOOR, YARD], total: 2 },
    '/cameras/events/': { items: [event(1, DOOR.id), event(2, YARD.id), event(3, DOOR.id)], total: 3 },
    '/cameras/events/unacknowledged/count': { count: 3 },
    'POST /cameras/events/acknowledge/bulk': { status: 'ok', acknowledged_count: 1 },
  });
});

it('events page: reviews what the account may change, and says how many the server marked', async () => {
  renderWithProviders(<CameraEventsPage />, { initialPath: '/cameras/events', routePath: '/cameras/events' });
  await screen.findByText('Yard');
  await waitFor(() => expect(screen.getAllByRole('button', { name: 'Review' }).map((b) => (b as HTMLButtonElement).disabled)).toEqual([false, true, false]));
  fireEvent.click(screen.getByRole('button', { name: 'Review all shown' }));
  await waitFor(() => expect(stub.writes()).toHaveLength(1));
  expect(stub.writes()[0].body).toEqual({ event_ids: ['ev-1', 'ev-3'] });
  expect(await screen.findByText('Marked 1 event reviewed')).toBeInTheDocument();
});

it('events view of the cameras page: the same', async () => {
  renderWithProviders(<CamerasPage />, { initialPath: '/cameras?view=events', routePath: '/cameras' });
  await screen.findByText('Yard');
  await waitFor(() => expect(screen.getAllByRole('button', { name: 'Acknowledge' }).map((b) => (b as HTMLButtonElement).disabled)).toEqual([false, true, false]));
  const ticks = screen.getAllByRole('checkbox', { name: /Front door|Yard/ });
  expect(ticks.map((b) => (b as HTMLButtonElement).disabled)).toEqual([false, true, false]);
  fireEvent.click(ticks[0]);
  fireEvent.click(ticks[2]);
  fireEvent.click(screen.getByRole('button', { name: /^Acknowledge \(?2/ }));
  await waitFor(() => expect(stub.writes()).toHaveLength(1));
  expect(await screen.findByText('1 event acknowledged')).toBeInTheDocument();
});
