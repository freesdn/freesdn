// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The panels of a camera for an account that may not change it: events, detection, schedules and access had usable
 * switches, sliders and buttons, and what was set there ended in a refusal. The server takes changes with
 * cameras.manage (grants: cameras.access) and a "write" level at the camera's site.
 */
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { cameras } from '@/demo/fixtures';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { signInAs, VIEW_ONLY_NOTE } from '@/pages/voip/__tests__/viewOnly';
import CameraDetailPage from '@/pages/cameras/CameraDetailPage';

const camera = cameras[0];
const WAIT = { timeout: 15_000 };
const oldAdapter = api.defaults.adapter;
const oldAuth = useAuthStore.getState();
beforeEach(() => {
  useSiteStore.setState({ selectedSiteId: null });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.url === '/cameras/access/grants' && config.method === 'get') {
      const grant = { id: 'g-1', user_id: 'u-9', user_name: 'Riley Okafor', user_email: null, camera_id: camera.id, access_level: 'viewer', can_live: true };
      return { config, status: 200, statusText: '', headers: {}, data: { items: [grant], total: 1 } } as AxiosResponse;
    }
    return demoAxiosAdapter(config);
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState(oldAuth);
});

const OPERATOR = ['cameras.view', 'cameras.playback', 'cameras.ptz'];
const asSiteAdmin = (level: 'read' | 'write') => {
  signInAs('site_admin', ['cameras.*']);
  useAuthStore.setState((s) => ({ user: { ...s.user, site_access: { [camera.site_id]: level, 'another-site': 'write' } } as User }));
};
const open = (tab: string) => renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${camera.id}/${tab}`, routePath: '/cameras/:id/:tab' });
/** What can be set in the open tab: buttons that change something, switches, sliders and fields. */
const controls = (names: RegExp) => [
  ...screen.queryAllByRole('switch'),
  ...screen.queryAllByRole('slider'),
  ...['textbox', 'spinbutton', 'combobox'].flatMap((role) => within(screen.getAllByRole('tabpanel')[0]).queryAllByRole(role)),
  ...screen.queryAllByRole('button', { name: names }),
];
const usable = (names: RegExp) => controls(names).filter((c) => !c.matches(':disabled') && !c.hasAttribute('data-disabled') && !c.hasAttribute('readonly'));

it('events: an operator reads them, and may not mark them', async () => {
  signInAs('operator', OPERATOR);
  open('events');
  expect((await screen.findAllByRole('button', { name: /^Acknowledge/ }, WAIT)).length).toBeGreaterThan(0);
  expect(usable(/^Acknowledge|^Ack all$/)).toEqual([]);
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
});

it.each(['Motion', 'Line crossing', 'Intrusion', 'Privacy masks', 'Face'])('detection, %s: an operator can set nothing, and the reason is there', async (name) => {
  signInAs('operator', OPERATOR);
  open('detection');
  const tab = await screen.findByRole('tab', { name: new RegExp(name, 'i') }, WAIT);
  await userEvent.click(tab);
  await screen.findByRole('button', { name: 'Save' }, WAIT);
  expect(usable(/^(Save|Edit area|Add )/)).toEqual([]);
  expect(screen.queryByRole('application', { name: /^Motion area/ })).toBeNull();
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
});

it.each([['an operator', () => signInAs('operator', OPERATOR)], ['a site admin who may only look at this site', () => asSiteAdmin('read')]])(
  'schedule: %s can switch, name and save nothing', async (_who, signIn) => {
    signIn();
    open('schedule');
    await screen.findByRole('button', { name: 'Save holidays' }, WAIT);
    await screen.findByRole('switch', { name: 'Enable recording schedule' }, WAIT);
    await screen.findByRole('switch', { name: 'Enable holiday recording schedule' }, WAIT);
    expect(usable(/^Save/)).toEqual([]);
    expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  });

it('access: a site admin who may only look at this site gives and takes no access', async () => {
  asSiteAdmin('read');
  const view = open('access');
  await screen.findByText('Riley Okafor', undefined, WAIT);
  expect(screen.getByRole('button', { name: 'Grant access' })).toBeDisabled();
  expect(screen.getByRole('button', { name: /^Revoke the access of / })).toBeDisabled();
  expect(screen.getByRole('combobox', { name: /^Access level of / })).toBeDisabled();
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  view.unmount();
  asSiteAdmin('write');
  open('access');
  await screen.findByText('Riley Okafor', undefined, WAIT);
  expect(screen.getByRole('button', { name: 'Grant access' })).toBeEnabled();
  expect(screen.getByRole('button', { name: /^Revoke the access of / })).toBeEnabled();
});

it('image: a site admin who may only look at this site moves no level', async () => {
  asSiteAdmin('read');
  const view = open('image');
  expect((await screen.findAllByRole('slider', undefined, WAIT)).length).toBeGreaterThan(0);
  expect(usable(/^(Save|Reset|On|Off|Auto)$/)).toEqual([]);
  view.unmount();
  asSiteAdmin('write');
  open('image');
  expect((await screen.findAllByRole('slider', undefined, WAIT)).length).toBeGreaterThan(0);
  expect(usable(/^(On|Off|Auto)$/).length).toBeGreaterThan(0);
});
