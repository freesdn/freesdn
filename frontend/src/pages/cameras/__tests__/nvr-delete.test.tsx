// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Deleting an NVR deletes its cameras too. The question said so only on one of the three ways in and never how many,
 * and deleting one NVR with two cameras from the list ended in "1 camera deleted" (UI walk 2026-12-22).
 */
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import NVRDetailPage from '../NVRDetailPage';
import NVRListPage from '../NVRListPage';
import { signIn, Status, stubApi } from './camerasApiStub';

const nvr = (n: number, name: string) => ({
  id: `3c4d5e6f-1111-4222-8333-44445555666${n}`, name, status: 'online', vendor: 'hikvision', ip_address: `198.51.100.4${n}`, port: 80, channel_count: 16,
});
const A = nvr(1, 'Main NVR');
const B = nvr(2, 'Yard NVR');
const cam = (n: number, nvr_id: string | null) => ({ id: `11111111-0000-4000-8000-00000000000${n}`, name: `Camera ${n}`, status: 'online', nvr_id });
let stub: ReturnType<typeof stubApi>;

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  signIn();
  stub = stubApi({
    '/cameras/nvrs/': { items: [A, B], total: 2 },
    '/cameras/nvrs/stats': { total: 2, online: 2, offline: 0, error: 0 },
    '/cameras': { items: [cam(1, A.id), cam(2, A.id), cam(3, B.id), cam(4, null)], total: 4 },
    [`/cameras/nvrs/${A.id}`]: A,
    [`/cameras/nvrs/${A.id}/channels`]: { items: [] },
  });
});

async function selectInTable(...names: string[]) {
  renderWithProviders(<NVRListPage />, { initialPath: '/cameras/nvrs', routePath: '/cameras/nvrs' });
  await screen.findAllByText('Main NVR');
  fireEvent.click(screen.getByRole('button', { name: 'Table view' }));
  for (const name of names) {
    const row = (await screen.findByText(name)).closest('tr') as HTMLElement;
    fireEvent.click(within(row).getByRole('checkbox'));
  }
  fireEvent.click(await screen.findByRole('button', { name: 'Delete' }));
  return screen.findByRole('alertdialog');
}

it('deleting two NVRs names them, counts their cameras and reports NVRs', async () => {
  const dialog = await selectInTable('Main NVR', 'Yard NVR');
  expect(dialog).toHaveTextContent('Delete 2 NVRs?');
  expect(dialog).toHaveTextContent('Main NVR, Yard NVR');
  await waitFor(() => expect(dialog).toHaveTextContent('The 3 cameras recorded there are deleted from FreeSDN as well.'));
  fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
  expect((await screen.findAllByText('2 NVRs deleted')).length).toBeGreaterThan(0);
  expect(screen.queryByText(/cameras? deleted$/)).toBeNull();
});

it('says how many NVRs could not be deleted, and why', async () => {
  stub.answers[`DELETE /cameras/nvrs/${B.id}`] = new Status(500, { detail: 'The database did not answer.' });
  const dialog = await selectInTable('Main NVR', 'Yard NVR');
  fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
  expect((await screen.findAllByText('1 of 2 NVRs deleted, 1 failed')).length).toBeGreaterThan(0);
  expect(screen.getAllByText('The database did not answer.').length).toBeGreaterThan(0);
});

it('the NVR page says the same, and without a count while the cameras cannot be read', async () => {
  stub.answers['/cameras'] = new Status(502);
  const user = userEvent.setup();
  renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${A.id}`, routePath: '/cameras/nvrs/:id' });
  await user.click(await screen.findByRole('button', { name: 'More actions' }));
  await user.click(await screen.findByRole('menuitem', { name: /Delete NVR/ }));
  const dialog = await screen.findByRole('alertdialog');
  expect(dialog).toHaveTextContent('All cameras recorded there are deleted from FreeSDN as well.');
});

const limited = (permissions: string[], site_access: Record<string, 'read' | 'write' | 'admin'> | null = null) =>
  useAuthStore.setState({ user: { ...makeUser({ role: 'site_admin', is_org_admin: false, permissions }), site_access } });
afterEach(() => useAuthStore.setState({ user: null }));

it('the NVR page offers sync, settings and delete only to who may use them', async () => {
  const user = userEvent.setup();
  stub.answers[`/cameras/nvrs/${A.id}`] = { ...A, site_id: 'site-a' };
  const states = async () => {
    const view = renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${A.id}`, routePath: '/cameras/nvrs/:id' });
    const sync = await screen.findByRole('button', { name: 'Sync' });
    const usable = [sync, screen.getByRole('button', { name: 'Settings' })].map((b) => !b.hasAttribute('disabled'));
    await user.click(screen.getByRole('button', { name: 'More actions' }));
    usable.push(!(await screen.findByRole('menuitem', { name: /Delete NVR/ })).hasAttribute('data-disabled'));
    view.unmount();
    return usable;
  };
  limited(['cameras.view']);
  expect(await states()).toEqual([false, false, false]);
  limited(['cameras.*']);
  expect(await states()).toEqual([true, true, true]);
  limited(['cameras.*'], { 'site-a': 'read', 'site-b': 'admin' });
  expect(await states()).toEqual([false, false, false]);
  limited(['cameras.*'], { 'site-a': 'write' });
  expect(await states()).toEqual([true, true, false]);
});
