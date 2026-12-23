// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * "Please select a controller type" stayed after a type was chosen, and "Connection successful" stayed after the host
 * or the password was changed, so it spoke of a connection nobody had tested.
 */
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import { controllersApi } from '@/lib/api';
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
