// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Whom a camera grant can be given to. The form asked for the list of users, which is for organization
 * administrators; a site administrator manages camera grants too and had nobody to choose (E1054).
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { createInstance, type BackendModule } from 'i18next';
import { Suspense } from 'react';
import { I18nextProvider } from 'react-i18next';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import common from '../../../../public/locales/en/common.json';
import { CameraAccessPanel } from '../CameraAccessPanel';

const oldAdapter = api.defaults.adapter;
let asked: string[];
let sent: Record<string, unknown>[];
let people: Array<{ id: string; name: string | null; role: string }>;

beforeEach(() => {
  asked = [];
  sent = [];
  people = [
    { id: 'aaaaaaaa-0000-4000-8000-000000000001', name: 'Riley Okafor', role: 'operator' },
    { id: 'bbbbbbbb-0000-4000-8000-000000000002', name: null, role: 'viewer' },
  ];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    asked.push(url);
    const as = (data: unknown) => ({ config, data, status: 200, statusText: '', headers: {} }) as AxiosResponse;
    if (url === '/cameras/access/people') return as({ items: people, total: people.length });
    if (url === '/cameras/access/grants' && config.method === 'post') {
      sent.push(JSON.parse(String(config.data)));
      return as({ id: 'g-1' });
    }
    return demoAxiosAdapter(config);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

async function openForm() {
  const user = userEvent.setup();
  renderWithProviders(<CameraAccessPanel cameraId="cam-1" cameraName="Lobby" />);
  await user.click((await screen.findAllByRole('button', { name: 'Grant access' }))[0]);
  return user;
}

it('offers the people the server names, with their role, and gives one a grant', async () => {
  const user = await openForm();
  await user.click(await screen.findByRole('combobox', { name: 'User' }));
  expect(await screen.findByRole('option', { name: 'Account without a name, bbbbbbbb (Viewer)' })).toBeInTheDocument();
  await user.click(screen.getByRole('option', { name: 'Riley Okafor (Operator)' }));
  await user.click(screen.getAllByRole('button', { name: 'Grant access' }).slice(-1)[0]);
  await waitFor(() => expect(sent[0]).toMatchObject({ user_id: people[0].id, camera_id: 'cam-1' }));
  expect(asked.some((url) => url.startsWith('/users'))).toBe(false);
});

it('asks by name before a grant is taken away when the e-mail is withheld', async () => {
  const demo = api.defaults.adapter as typeof demoAxiosAdapter;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => (String(config.url) === '/cameras/access/grants'
    ? { config, status: 200, statusText: '', headers: {}, data: { items: [{ id: 'g-1', user_id: people[0].id, user_email: null, user_name: 'Riley Okafor', camera_id: 'cam-1', can_view: true }], total: 1 } } as AxiosResponse
    : demo(config));
  const user = userEvent.setup();
  renderWithProviders(<CameraAccessPanel cameraId="cam-1" cameraName="Lobby" />);
  await screen.findByText('Riley Okafor');
  expect(screen.getByRole('combobox', { name: 'Access level of Riley Okafor' })).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Revoke the access of Riley Okafor' }));
  expect(await screen.findByRole('alertdialog')).toHaveTextContent(/Riley Okafor/);
  expect(screen.getByRole('alertdialog')).not.toHaveTextContent(people[0].id);
});

it('keeps the page and the focus while the names of the roles are still being loaded', async () => {
  // The camera page has not loaded the "users" texts yet: opening the form took the whole page away for a moment.
  const backend: BackendModule = { type: 'backend', init: () => {}, read: (_lng, ns, done) => { if (ns === 'common') done(null, common); } };
  const i18n = createInstance();
  void i18n.use(backend).init({ lng: 'en', fallbackLng: 'en', ns: ['common', 'cameras'], defaultNS: 'common', partialBundledLanguages: true, resources: { en: { cameras: {} } }, react: { useSuspense: true } });
  const user = userEvent.setup();
  renderWithProviders(<I18nextProvider i18n={i18n}><Suspense fallback={<p>The page is loading</p>}><CameraAccessPanel cameraId="cam-1" cameraName="Lobby" /></Suspense></I18nextProvider>);
  await user.click((await screen.findAllByRole('button', { name: 'Grant access' }))[0]);
  expect(screen.queryByText('The page is loading')).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
  expect(screen.getByRole('combobox', { name: 'User' })).toBeInTheDocument();
});

it('says when there is nobody to choose', async () => {
  people = [];
  await openForm();
  expect(await screen.findByText(/There is nobody to give access to/)).toBeInTheDocument();
});
