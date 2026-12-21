// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A FreePBX sync that could not read some parts says which, grouped by reason, and its card stays until it is
 * closed. The sync result's `errors` (db506d619) were not shown, the card closed itself after five seconds and the
 * toast said trunks and IVRs were up to date when they had not been read.
 */
import type { AxiosResponse } from 'axios';
import { act, cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PBXDetailPage from '../PBXDetailPage';
import { groupSyncGaps, countSyncGaps } from '../pbxSyncGaps';

const PBX_ID = '5b6c7d8e-1111-4222-8333-444455556666';
const WEB = 'FreePBX offers this only on its admin web pages, which need the web login.';
const AMI = 'Voicemail boxes are listed through AMI, which is not connected for this PBX';
const oldAdapter = api.defaults.adapter;

describe('groupSyncGaps', () => {
  it('groups entries that share a reason', () => {
    const groups = groupSyncGaps([`Trunk: ${WEB}`, `Queues: ${WEB}`, `Voicemail: ${AMI}`, 'odd entry', 7, '']);
    expect(groups).toEqual([
      { reason: WEB, labels: ['Trunk', 'Queues'] },
      { reason: AMI, labels: ['Voicemail'] },
      { reason: 'odd entry', labels: [] },
    ]);
    expect(countSyncGaps([`Trunk: ${WEB}`, '', null])).toBe(1);
    expect(groupSyncGaps(undefined)).toEqual([]);
  });
});

beforeEach(() => {
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    let data: unknown = {};
    if (config.url === `/voip/pbx/${PBX_ID}`) {
      data = { id: PBX_ID, name: 'Main PBX', pbx_type: 'freepbx', ip_address: '198.51.100.30', api_port: 443, sip_port: 5060, is_active: true };
    }
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

function complete(errors: string[]) {
  act(() => {
    window.dispatchEvent(new CustomEvent('freesdn:pbx-sync', {
      detail: { type: 'pbx.sync.completed', data: { pbx_id: PBX_ID, result: { summary: { extensions: 12 }, errors } } },
    }));
  });
}

it('lists what the sync could not read, one reason per group, until closed', async () => {
  const user = userEvent.setup();
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}/overview`, routePath: '/voip/pbx/:id/:tab' });
  await screen.findAllByText('Main PBX');
  complete([`Trunk: ${WEB}`, `Queues: ${WEB}`, `IVRs: ${WEB}`, `Voicemail: ${AMI}`]);

  const gaps = await screen.findByRole('region', { name: 'Not read in this sync' });
  expect(within(gaps).getByText('Trunk, Queues, and IVRs')).toBeInTheDocument();
  expect(within(gaps).getAllByText(WEB)).toHaveLength(1);
  expect(within(gaps).getByText(AMI)).toBeInTheDocument();
  expect(screen.getAllByText('Sync finished; some parts could not be read').length).toBeGreaterThan(0);
  expect(screen.queryByText('Extensions, trunks, ring groups and IVRs are up to date.')).not.toBeInTheDocument();

  await user.click(within(gaps).getByRole('button', { name: 'Close' }));
  expect(screen.queryByRole('region', { name: 'Not read in this sync' })).not.toBeInTheDocument();
});

it('says up to date when nothing was missed', async () => {
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}/overview`, routePath: '/voip/pbx/:id/:tab' });
  await screen.findAllByText('Main PBX');
  complete([]);
  expect((await screen.findAllByText('Sync complete')).length).toBeGreaterThan(0);
  expect(screen.queryByRole('region', { name: 'Not read in this sync' })).not.toBeInTheDocument();
});

it('lists what a failed sync could not read (errors at the top level of the event)', async () => {
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}/overview`, routePath: '/voip/pbx/:id/:tab' });
  await screen.findAllByText('Main PBX');
  act(() => {
    window.dispatchEvent(new CustomEvent('freesdn:pbx-sync', { detail: { type: 'pbx.sync.started', data: { pbx_id: PBX_ID } } }));
    window.dispatchEvent(new CustomEvent('freesdn:pbx-sync', {
      detail: { type: 'pbx.sync.failed', data: { pbx_id: PBX_ID, error: 'Saving the sync failed.', errors: [`Trunk: ${WEB}`] } },
    }));
  });
  const gaps = await screen.findByRole('region', { name: 'Not read in this sync' });
  expect(within(gaps).getByText(WEB)).toBeInTheDocument();
});
