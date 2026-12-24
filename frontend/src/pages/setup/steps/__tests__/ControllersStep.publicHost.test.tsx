// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A controller at a public address: the server asks before it sends the login there, and the wizard shows it. */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent, { type UserEvent } from '@testing-library/user-event';
import { AxiosError, type AxiosResponse } from 'axios';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api, sitesApi } from '@/lib/api';
import { ControllersStep } from '@/pages/setup/steps/ControllersStep';
import { useSetupStore } from '@/stores/setupStore';
import { fillIn, renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 30_000 });

const PUBLIC = '198.51.100.7';
const OTHER = '198.51.100.8';
/** The server's words (setup/service.py). */
const QUESTION = "This controller's host resolves to a PUBLIC address; its credentials would be sent there. Nothing was sent or stored. Resubmit with confirm_public_host=true to allow a public-internet controller.";

type Request = { path: string; host: string; agreed: boolean };
const requests: Request[] = [];

beforeEach(() => {
  requests.length = 0;
  useSetupStore.getState().reset();
  useSetupStore.setState({ siteId: '22222222-2222-4222-8222-222222222222' });
  vi.spyOn(sitesApi, 'getAll').mockResolvedValue({ data: { items: [], total: 0 } } as never);
  vi.spyOn(api, 'get').mockResolvedValue({ data: [
    { adapter_id: 'mikrotik', name: 'MikroTik RouterOS', vendor: 'MikroTik', description: '', requires_controller: true },
    { adapter_id: 'omada', name: 'Omada', vendor: 'TP-Link', description: '', requires_controller: true },
  ] });
  vi.spyOn(api, 'post').mockImplementation(async (path, body, config) => {
    const agreed = (config?.params as { confirm_public_host?: boolean } | undefined)?.confirm_public_host === true;
    requests.push({ path, host: (body as { host: string }).host, agreed });
    if (!agreed) {
      const response = { status: 409, data: { error: { code: 409, message: QUESTION, type: 'confirmation_required' } } } as AxiosResponse;
      throw new AxiosError('Conflict', 'ERR_BAD_REQUEST', undefined, null, response);
    }
    if (path === '/controllers/probe-remote-sites') return { data: { remote_sites: [{ id: 'r1', name: 'Attic' }], freesdn_sites: [] } };
    return { data: { success: true, controller_id: 'c1', devices_found: 1 } };
  });
});
afterEach(() => vi.restoreAllMocks());

async function test(host: string, type = /mikrotik/i) {
  const user = userEvent.setup();
  renderWithProviders(<ControllersStep onNext={vi.fn()} onPrevious={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: /add controller/i }));
  await user.click(screen.getByRole('combobox', { name: /controller type/i }));
  await user.click(await screen.findByRole('option', { name: type }));
  await fillIn(user, screen.getByLabelText(/display name/i), 'Edge');
  await fillIn(user, screen.getByLabelText(/host\/url/i), host);
  await fillIn(user, screen.getByLabelText(/username/i), 'reader');
  await fillIn(user, screen.getByLabelText(/password/i), 'made-up');
  await pressTest(user);
  return user;
}
const pressTest = (user: UserEvent) => user.click(screen.getByRole('button', { name: /test connection/i }));
const question = () => screen.findByRole('alertdialog');
const add = () => screen.getByRole('button', { name: /add controller/i });

it('asks before the login goes to a public address, once for the test and for adding it', async () => {
  const user = await test(PUBLIC);
  const dialog = await question();
  expect(dialog).toHaveTextContent('Nothing was sent or stored.');
  expect(dialog).not.toHaveTextContent('confirm_public_host');
  expect(requests).toEqual([{ path: '/setup/controllers/test', host: PUBLIC, agreed: false }]);

  await user.click(within(dialog).getByRole('button', { name: 'Continue' }));
  await waitFor(() => expect(add()).toBeEnabled());
  await user.click(add());
  await waitFor(() => expect(requests).toHaveLength(3));
  expect(requests.slice(1)).toEqual([
    { path: '/setup/controllers/test', host: PUBLIC, agreed: true },
    { path: '/setup/controllers', host: PUBLIC, agreed: true },
  ]);
});

it('sends nothing more after a no, and shows no failure', async () => {
  const user = await test(PUBLIC);
  await user.click(within(await question()).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
  expect(requests).toHaveLength(1);
  expect(add()).toBeDisabled();
  expect(screen.queryByText(/PUBLIC address/)).not.toBeInTheDocument();
  expect(screen.queryByText(/connection test failed/i)).not.toBeInTheDocument();
});

it('asks again about another address', async () => {
  const user = await test(PUBLIC);
  await user.click(within(await question()).getByRole('button', { name: 'Continue' }));
  await waitFor(() => expect(add()).toBeEnabled());

  await user.clear(screen.getByLabelText(/host\/url/i));
  await fillIn(user, screen.getByLabelText(/host\/url/i), OTHER);
  expect(add()).toBeDisabled();
  await pressTest(user);
  await question();
  expect(requests[requests.length - 1]).toEqual({ path: '/setup/controllers/test', host: OTHER, agreed: false });
});

it('reads the sites of an Omada controller with the same yes', async () => {
  const user = await test(PUBLIC, /omada/i);
  await user.click(within(await question()).getByRole('button', { name: 'Continue' }));
  const next = await screen.findByRole('button', { name: /map sites|next|site/i });
  await waitFor(() => expect(next).toBeEnabled());
  await user.click(next);
  expect(await screen.findByText('Attic')).toBeInTheDocument();
  expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
  expect(requests[requests.length - 1]).toEqual({ path: '/controllers/probe-remote-sites', host: PUBLIC, agreed: true });
});
