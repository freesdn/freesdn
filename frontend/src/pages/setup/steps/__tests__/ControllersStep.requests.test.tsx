// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The setup wizard could not add a controller from 2026-10-08 to 27.01.0-beta.2: the page sent an empty site ID, the
 * server refused it, and each side's own tests passed. This test clicks through the step with the real API client and
 * compares every request with controllers-step.requests.json. A backend test sends the same file to the real routes,
 * so neither side can change alone.
 */
import { screen, waitFor } from '@testing-library/react';
import userEvent, { type UserEvent } from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { fakeApi } from '@/pages/voip/__tests__/fakeApi';
import { ControllersStep } from '@/pages/setup/steps/ControllersStep';
import { useSetupStore } from '@/stores/setupStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import expected from './controllers-step.requests.json';

vi.setConfig({ testTimeout: 30_000 });

const types = [['omada', 'TP-Link Omada'], ['opnsense', 'OPNsense']].map(([adapter_id, name]) => ({ adapter_id, name, vendor: name, description: '', requires_controller: true }));
const sites = [{ id: expected.wizard_site_id, name: 'Head office' }, { id: expected.second_site_id, name: 'Branch' }];

const { writes } = fakeApi(({ path }) => {
  if (path === '/setup/controllers/types') return types;
  if (path === '/setup/controllers/test') return { success: true, adapter_id: 'x', host: 'x', devices_found: 2 };
  if (path === '/controllers/probe-remote-sites') return { remote_sites: [{ id: 'remote-a', name: 'Remote A' }, { id: 'remote-b', name: 'Remote B' }], freesdn_sites: sites };
  if (path === '/setup/controllers') return { success: true, controller_id: 'c1' };
  if (path === '/sites') return { items: sites, total: 2 };
  return undefined;
});

beforeEach(() => {
  useSetupStore.getState().reset();
  useSetupStore.setState({ siteId: expected.wizard_site_id });
});

const choose = async (user: UserEvent, box: HTMLElement, option: RegExp) => {
  await user.click(box);
  await user.click(await screen.findByRole('option', { name: option }));
};
const field = (label: RegExp) => screen.getByLabelText(label);

async function openForm(type: RegExp, name: string) {
  const user = userEvent.setup();
  renderWithProviders(<ControllersStep onNext={vi.fn()} onPrevious={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: /add controller/i }));
  await choose(user, screen.getByRole('combobox', { name: /controller type/i }), type);
  await fillIn(user, field(/display name/i), name);
  return user;
}

async function fillLocal(user: UserEvent, host: string) {
  await fillIn(user, field(/host\/url/i), host);
  await fillIn(user, field(/username|^API key/i), 'wizard');
  await fillIn(user, field(/password|^API secret/i), 'made-up');
}

const press = async (user: UserEvent, name: RegExp) => {
  const button = await screen.findByRole('button', { name });
  await waitFor(() => expect(button).toBeEnabled());
  await user.click(button);
};

/** Tests, reads the sites (Omada), binds them as told, adds; then every request is compared. */
async function finish(user: UserEvent, name: keyof typeof expected.cases, bind?: { row: number; site: RegExp }) {
  const steps: { path: string; body: unknown }[] = Object.values(expected.cases[name]);
  await press(user, /test connection/i);
  if (steps.length === 3) {
    await press(user, /bind sites/i);
    await screen.findByText('Remote A');
    if (bind) await choose(user, screen.getAllByRole('combobox')[bind.row], bind.site);
  }
  await press(user, /add controller/i);
  await waitFor(() => expect(writes()).toHaveLength(steps.length));
  expect(writes().map(({ path, body }) => ({ path, body }))).toEqual(steps);
}

it('Omada at a local address, one of its sites bound', async () => {
  const user = await openForm(/omada/i, 'Main office');
  await fillLocal(user, '192.0.2.10');
  await finish(user, 'omada_local', { row: 1, site: /branch/i });
});

it('Omada at another port without a certificate check, no site bound', async () => {
  const user = await openForm(/omada/i, 'Main office');
  await fillLocal(user, 'https://192.0.2.10:29443/');
  await user.click(screen.getByRole('switch', { name: /verify ssl/i }));
  await finish(user, 'omada_local_no_binding');
});

it('Omada in the cloud, one of its sites bound', async () => {
  const user = await openForm(/omada/i, 'Cloud office');
  await user.click(screen.getByRole('button', { name: 'Cloud' }));
  await choose(user, screen.getByRole('combobox', { name: /cloud region/i }), /euw1/i);
  await fillIn(user, field(/client id/i), 'made-up-id');
  await fillIn(user, field(/client secret/i), 'made-up-secret');
  await fillIn(user, field(/controller id/i), '0123456789abcdef0123456789abcdef');
  await finish(user, 'omada_cloud', { row: 0, site: /head office/i });
});

it('a vendor without sites of its own', async () => {
  const user = await openForm(/opnsense/i, 'Edge firewall');
  await fillLocal(user, '192.0.2.1');
  await finish(user, 'opnsense');
});
