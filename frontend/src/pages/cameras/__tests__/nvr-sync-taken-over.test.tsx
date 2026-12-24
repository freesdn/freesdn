// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A sync that finds a camera on the channel of a deleted one gives it the access rights and groups the deleted one had.
 * The server says how many; both pages with a sync button pass it on.
 */
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import NVRDetailPage from '../NVRDetailPage';
import NVRListPage from '../NVRListPage';
import { signIn, Status, stubApi } from './camerasApiStub';

const A = { id: '3c4d5e6f-1111-4222-8333-444455556661', name: 'Main NVR', status: 'online', vendor: 'hikvision', ip_address: '198.51.100.41', port: 80, channel_count: 4 };
const B = { ...A, id: '3c4d5e6f-1111-4222-8333-444455556662', name: 'Yard NVR', ip_address: '198.51.100.42' };
const NOTE = 'New cameras on the channels of deleted ones have the same access as those had. Access rights: 2, groups: 1.';
const reply = (grants_taken_over: number, groups_taken_over: number) => ({ added: 1, removed: 0, updated: 3, grants_taken_over, groups_taken_over });
let stub: ReturnType<typeof stubApi>;

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  signIn();
  stub = stubApi({
    '/cameras/nvrs/': { items: [A, B], total: 2 },
    '/cameras/nvrs/stats': { total: 2, online: 2, offline: 0, error: 0 },
    '/cameras': { items: [], total: 0 },
    [`/cameras/nvrs/${A.id}`]: A,
    [`/cameras/nvrs/${A.id}/channels`]: { items: [] },
    [`POST /cameras/nvrs/${A.id}/sync`]: reply(2, 1),
    [`POST /cameras/nvrs/${B.id}/sync`]: new Status(503, { detail: 'Recorder is offline' }),
  });
});

const detail = () => renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${A.id}`, routePath: '/cameras/nvrs/:id' });
const sync = async () => fireEvent.click((await screen.findAllByRole('button', { name: /^Sync/ }))[0]);

it('the NVR page says what new cameras took over', async () => {
  detail();
  await sync();
  expect((await screen.findAllByText(NOTE)).length).toBeGreaterThan(0);
});

async function syncBothInTheList() {
  const { queryClient } = renderWithProviders(<NVRListPage />, { initialPath: '/cameras/nvrs', routePath: '/cameras/nvrs' });
  queryClient.setQueryDefaults(['cameras'], { gcTime: Infinity });
  queryClient.setQueryData(['cameras', { siteId: null }], { items: [], total: 0 });
  await screen.findAllByText('Main NVR');
  fireEvent.click(screen.getByRole('button', { name: 'Table view' }));
  for (const name of ['Main NVR', 'Yard NVR']) {
    fireEvent.click(within((await screen.findByText(name)).closest('tr') as HTMLElement).getByRole('checkbox'));
  }
  fireEvent.click(await screen.findByRole('button', { name: /^Sync/ }));
  return queryClient;
}

it('the NVR list says it too, and names the recorder of each message', async () => {
  await syncBothInTheList();
  expect((await screen.findAllByText(`Main NVR. ${NOTE}`)).length).toBeGreaterThan(0);
  expect((await screen.findAllByText('Yard NVR: Recorder is offline')).length).toBeGreaterThan(0);
});

it('reads the cameras again, which the sync may have added', async () => {
  const queryClient = await syncBothInTheList();
  await waitFor(() => expect(queryClient.getQueryState(['cameras', { siteId: null }])?.isInvalidated).toBe(true));
});

it('says nothing of it when nothing was taken over', async () => {
  stub.answers[`POST /cameras/nvrs/${A.id}/sync`] = reply(0, 0);
  detail();
  await sync();
  await waitFor(() => expect(stub.writes()).toHaveLength(1));
  expect((await screen.findAllByText('NVR synced successfully')).length).toBeGreaterThan(0);
  expect(screen.queryByText(/Access rights/)).toBeNull();
});
