// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The camera pages for an account that may only look: every change button was usable and ended in a 403. The server
 * takes changes with cameras.manage, and adding a device or a recorder with cameras.nvr.
 */
import { screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { cameras } from '@/demo/fixtures';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { expectDisabled, signInAs, VIEW_ONLY_NOTE } from '@/pages/voip/__tests__/viewOnly';
import CameraDetailPage from '../CameraDetailPage';
import CameraEventsPage from '../CameraEventsPage';
import CamerasPage from '../CamerasPage';
import NVRListPage from '../NVRListPage';

const WAIT = { timeout: 15_000 };
const oldAdapter = api.defaults.adapter;
const oldAuth = useAuthStore.getState();
beforeEach(() => {
  api.defaults.adapter = demoAxiosAdapter;
  useSiteStore.setState({ selectedSiteId: null });
  signInAs('viewer', ['cameras.view', 'cameras.playback']);
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState(oldAuth);
});

it('cameras: nothing to add and no group to make, while the walls stay', async () => {
  renderWithProviders(<CamerasPage />, { initialPath: '/cameras' });
  await screen.findAllByText('Front Door Camera', undefined, WAIT);
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expectDisabled(['Add camera', 'New group']);
  for (const wall of screen.getAllByRole('button', { name: 'Live wall' })) expect(wall).toBeEnabled();
});

it('camera: no setting to save, no clip and no evidence hold', async () => {
  const id = cameras[0].id;
  renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${id}/recordings`, routePath: '/cameras/:id/:tab' });
  await screen.findByRole('button', { name: 'Hold as evidence' }, WAIT);
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  for (const label of ['Start', 'End']) {
    for (const field of screen.getAllByLabelText(label)) expect(field).toBeEnabled();
  }
  expectDisabled(['Hold as evidence', 'Download clip']);
});

it('events: nothing to mark as reviewed', async () => {
  renderWithProviders(<CameraEventsPage />, { initialPath: '/cameras/events' });
  await waitFor(() => expect(screen.getAllByRole('button', { name: /^Review: / }).length).toBeGreaterThan(0), WAIT);
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expectDisabled([/^Review: /, 'Review all shown']);
});

it('recorders: nothing to add', async () => {
  renderWithProviders(<NVRListPage />, { initialPath: '/cameras/nvrs' });
  expect(await screen.findByText(VIEW_ONLY_NOTE, undefined, WAIT)).toBeInTheDocument();
  expectDisabled(['Add NVR']);
});
