// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Camera events, UI walk 2026-12-22: the type filter sent codes the server never stores (so "Face" found nothing) and
 * the camera's own Events tab showed codes instead of words; with a site chosen, the events of other sites were
 * listed as "Unknown camera"; and a tab with nothing in the newest 100 events hid that there are more to look through.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { EventFeedPanel } from '@/components/cameras/CameraEventAlerts';
import CameraEventsPage from '../CameraEventsPage';
import CamerasPage from '../CamerasPage';
import { settle, signIn, stubApi } from './camerasApiStub';

const camera = (id: string, name: string, site: string) => ({
  id, name, site_id: site, status: 'online', vendor: 'hikvision', ip_address: '198.51.100.7',
});
const DOOR = camera('11111111-0000-4000-8000-000000000001', 'Front door', 'site-a');
const YARD = camera('11111111-0000-4000-8000-000000000002', 'Yard', 'site-b');
const event = (n: number, camera_id: string, event_type: string, more = {}) => ({
  id: `ev-${n}`, camera_id, event_type, description: `Event ${n}`, timestamp: '2026-12-22T08:00:00Z',
  is_acknowledged: false, metadata_json: {}, ...more,
});

let stub: ReturnType<typeof stubApi>;
beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  signIn();
  stub = stubApi({
    '/cameras': (c: { params?: { site_id?: string; status?: string } }) => {
      const items = [DOOR, YARD].filter((x) => (!c.params?.site_id || x.site_id === c.params.site_id) && (!c.params?.status || x.status === c.params.status));
      return { items, total: items.length };
    },
    '/cameras/events/': { items: [event(1, DOOR.id, 'line_cross'), event(2, YARD.id, 'face')], total: 2 },
    '/cameras/events/unacknowledged/count': { count: 2 },
  });
});
afterEach(() => useSiteStore.setState({ selectedSiteId: null, sites: [] }));

const eventsPage = () => renderWithProviders(<CameraEventsPage />, { initialPath: '/cameras/events', routePath: '/cameras/events' });
const eventsView = () => renderWithProviders(<CamerasPage />, { initialPath: '/cameras?view=events', routePath: '/cameras' });
const eventReads = () => stub.sent.filter((s) => s.url === '/cameras/events/');

describe('event types', () => {
  it('the filter offers the types the server stores and sends their codes', async () => {
    const user = userEvent.setup();
    eventsView();
    await screen.findByText('Event 1');
    await user.click(screen.getByRole('combobox', { name: 'Type' }));
    expect(screen.queryByRole('option', { name: /audio/i })).toBeNull();
    await user.click(await screen.findByRole('option', { name: 'Face' }));
    await waitFor(() => expect(eventReads().slice(-1)[0]?.params.event_type).toBe('face'));
  });

  it.each([['motion', 'Motion'], ['line_cross', 'Line crossing'], ['tamper', 'Tampering'], ['diskfull', 'Disk full'], ['license_plate', 'License plate'], ['VMD', 'Motion']])(
    "the camera's Events tab reads %s as %s", async (type, label) => {
      stub.answers['/cameras/events/'] = { items: [event(1, DOOR.id, type)], total: 1 };
      renderWithProviders(<EventFeedPanel cameraId={DOOR.id} />);
      expect(await screen.findByText(label)).toBeInTheDocument();
    });

  it('the words cover every type and alias of the server', async () => {
    const { cameraEventKind, cameraEventKeys } = await import('@/components/cameras/cameraEventTypes');
    const source = readFileSync(join(process.cwd(), '..', 'backend', 'app', 'modules', 'cameras', 'event_types.py'), 'utf8');
    const kinds = Object.fromEntries([...source.matchAll(/^([A-Z_]+) = "([a-z_]+)"$/gm)].map((m) => [m[1], m[2]]));
    const aliases = [...source.matchAll(/^ {4}"([a-z_]+)": ([A-Z_]+),$/gm)];
    expect(aliases.length).toBeGreaterThan(20);
    for (const [, raw, name] of aliases) expect(cameraEventKind(raw), raw).toBe(kinds[name]);
    for (const kind of Object.values(kinds)) expect(cameraEventKeys[kind], kind).toBeTruthy();
  });

  it('there is no Audio tab: no camera event has that type', async () => {
    eventsPage();
    await screen.findByText(/Event 1/);
    expect(screen.queryByRole('button', { name: /^Audio/ })).toBeNull();
    expect(screen.getByRole('button', { name: /^Face/ })).toBeInTheDocument();
  });
});

describe('with a site chosen', () => {
  beforeEach(() => useSiteStore.setState({ selectedSiteId: 'site-a', sites: [{ id: 'site-a', name: 'Head office' }, { id: 'site-b', name: 'Depot' }] }));

  it('the events page lists that site only, and reviews only what it lists', async () => {
    eventsPage();
    expect(await screen.findByText('Front door')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText(/Event 2/)).toBeNull());
    expect(screen.queryByText('Unknown camera')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Review all shown' }));
    await waitFor(() => expect(stub.writes()).toHaveLength(1));
    expect(stub.writes()[0].body).toEqual({ event_ids: ['ev-1'] });
    // The count in the header is not per site, and says so.
    expect(screen.getByText('2 unreviewed in all sites')).toBeInTheDocument();
  });

  it('the events view of the cameras page names the cameras of other sites and says the list is for all sites', async () => {
    eventsView();
    const row = (await screen.findByText('Event 2')).parentElement as HTMLElement;
    expect(await within(row).findByText(/Yard/)).toHaveTextContent('Yard, Depot');
    expect(screen.queryByText('Unknown camera')).toBeNull();
    expect(screen.getByText('This list shows the events of all sites.')).toBeInTheDocument();
  });
});

describe('a filter with nothing in the events read so far', () => {
  it('says how many were looked through and can read more', async () => {
    const page = Array.from({ length: 100 }, (_, i) => event(i, DOOR.id, 'motion'));
    stub.answers['/cameras/events/'] = (c: { params?: { limit?: number } }) => ({ items: page.slice(0, c.params?.limit), total: 240 });
    eventsPage();
    // Beside the tabs, whose counts cover only those: under the rows nobody saw it before scrolling to the end.
    const note = await screen.findByText('Only the newest 100 of 240 events were looked through.');
    expect(screen.getAllByText('New')[0].compareDocumentPosition(note)).toBe(Node.DOCUMENT_POSITION_PRECEDING);
    fireEvent.click(await screen.findByRole('button', { name: /^Face/ }));
    expect(screen.getByText('Only the newest 100 of 240 events were looked through.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
    await waitFor(() => expect(eventReads().slice(-1)[0]?.params.limit).toBe(200));
    await settle();
  });
});
