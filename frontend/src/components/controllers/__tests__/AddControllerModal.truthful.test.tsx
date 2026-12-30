// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * "Please select a controller type" stayed after a type was chosen, and "Connection successful" stayed after the host
 * or the password was changed, so it spoke of a connection nobody had tested.
 */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import { controllersApi, sitesApi } from '@/lib/api';
import { fillIn, renderWithProviders } from '@/test-utils';
import { AddControllerModal } from '../AddControllerModal';

afterEach(() => vi.restoreAllMocks());

async function chooseOpnsense(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole('combobox', { name: /Controller type/ }));
  await user.click(await screen.findByRole('option', { name: /OPNsense/ }));
}

it('takes the message away once a type is chosen', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AddControllerModal open onOpenChange={() => {}} />);
  await user.click(await screen.findByRole('button', { name: /^(Next|Add controller)$/ }));
  expect(await screen.findByText('Please select a controller type')).toBeInTheDocument();
  await chooseOpnsense(user);
  await waitFor(() => expect(screen.queryByText('Please select a controller type')).not.toBeInTheDocument());
}, 20_000);

async function testedConnection(user: ReturnType<typeof userEvent.setup>) {
  vi.spyOn(controllersApi, 'testConnection').mockResolvedValue({ data: { success: true, message: 'ok' } } as never);
  renderWithProviders(<AddControllerModal open onOpenChange={() => {}} />);
  await chooseOpnsense(user);
  await fillIn(user, screen.getByLabelText(/^Host/), '10.0.0.1');
  await fillIn(user, screen.getByLabelText(/^(Username|API key)/), 'reader');
  await fillIn(user, screen.getByLabelText(/^(Password|API secret)/), 'test-value');
  await user.click(screen.getByRole('button', { name: 'Test connection' }));
  expect(await screen.findByText('Connection successful')).toBeInTheDocument();
}

it('forgets the test when the host changes', async () => {
  const user = userEvent.setup();
  await testedConnection(user);
  await user.type(screen.getByLabelText(/^Host/), '2');
  expect(screen.queryByText('Connection successful')).not.toBeInTheDocument();
}, 20_000);

it('forgets the test when the certificate check changes, not when the name does', async () => {
  const user = userEvent.setup();
  await testedConnection(user);
  await user.type(screen.getByLabelText(/^Controller name/), 'Edge');
  expect(screen.getByText('Connection successful')).toBeInTheDocument();
  await user.click(screen.getByRole('switch', { name: /Verify/ }));
  expect(screen.queryByText('Connection successful')).not.toBeInTheDocument();
}, 20_000);

it('tells the result of the test to somebody who does not see it', async () => {
  const user = userEvent.setup();
  await testedConnection(user);
  expect(screen.getByRole('status', { name: 'Connection test' })).toHaveTextContent('Connection successful');
  vi.spyOn(controllersApi, 'testConnection').mockResolvedValue({ data: { success: false, message: 'no', error: 'Wrong login' } } as never);
  await user.click(screen.getByRole('button', { name: 'Test connection' }));
  expect(await screen.findByRole('alert', { name: 'Connection test' })).toHaveTextContent('Wrong login');
}, 20_000);

it('says what the test still needs while it is off', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AddControllerModal open onOpenChange={() => {}} />);
  const test = await screen.findByRole('button', { name: 'Test connection' });
  expect(test).toBeDisabled();
  await user.click(test.parentElement as HTMLElement);
  expect((await screen.findAllByText('Please select a controller type')).length).toBeGreaterThan(0);
  await chooseOpnsense(user);
  await user.click(screen.getByRole('button', { name: 'Test connection' }).parentElement as HTMLElement);
  expect((await screen.findAllByText('Host, username and password are required')).length).toBeGreaterThan(0);
}, 20_000);

const HQ = '22222222-2222-4222-8222-222222222222';

async function omadaSites(user: ReturnType<typeof userEvent.setup>, remote_sites: { id: string; name: string }[]) {
  vi.spyOn(sitesApi, 'getAll').mockResolvedValue({ data: { items: [{ id: HQ, name: 'HQ Campus' }], total: 1, page: 1, per_page: 100, pages: 1 } } as never);
  vi.spyOn(controllersApi, 'probeRemoteSites').mockResolvedValue({ data: { remote_sites } } as never);
  renderWithProviders(<AddControllerModal open onOpenChange={() => {}} />);
  await user.click(await screen.findByRole('combobox', { name: /Controller type/ }));
  await user.click(await screen.findByRole('option', { name: /Omada/ }));
  await fillIn(user, screen.getByLabelText(/^Controller name/), 'Edge');
  await fillIn(user, screen.getByLabelText(/^Host/), '10.0.0.1');
  await fillIn(user, screen.getByLabelText(/^Username/), 'reader');
  await fillIn(user, screen.getByLabelText(/^Password/), 'made-up');
  await user.click(screen.getByRole('button', { name: 'Next' }));
}

it('asks for a site when no Omada site is mapped, instead of sending a controller without one', async () => {
  const user = userEvent.setup();
  const create = vi.spyOn(controllersApi, 'create').mockResolvedValue({ data: { id: 'c1' } } as never);
  await omadaSites(user, [{ id: 'r1', name: 'Attic' }, { id: 'r2', name: 'Cellar' }]);
  // Each list is named after the site of the controller it maps.
  const attic = await screen.findByRole('combobox', { name: 'Attic' });
  expect(screen.getByRole('combobox', { name: 'Cellar' })).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Add controller' }));
  expect(await screen.findByText(/A controller belongs to a FreeSDN site/)).toBeInTheDocument();
  expect(create).not.toHaveBeenCalled();
  await user.click(attic);
  await user.click(await screen.findByRole('option', { name: 'HQ Campus' }));
  await user.click(screen.getByRole('button', { name: 'Add controller' }));
  await waitFor(() => expect(create).toHaveBeenCalled());
  expect(create.mock.calls[0][0]).toMatchObject({ site_id: HQ, site_mappings: { r1: HQ } });
}, 20_000);

it('offers the site itself when the Omada controller has none to map', async () => {
  const user = userEvent.setup();
  const create = vi.spyOn(controllersApi, 'create').mockResolvedValue({ data: { id: 'c1' } } as never);
  await omadaSites(user, []);
  await screen.findByText(/No sites found on the controller/);
  expect(screen.queryByText(/has 0 sites/)).not.toBeInTheDocument();
  await user.click(screen.getByRole('combobox', { name: /^Site/ }));
  await user.click(await screen.findByRole('option', { name: 'HQ Campus' }));
  await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Add controller' }));
  await waitFor(() => expect(create).toHaveBeenCalled());
  expect(create.mock.calls[0][0]).toMatchObject({ site_id: HQ });
}, 20_000);
