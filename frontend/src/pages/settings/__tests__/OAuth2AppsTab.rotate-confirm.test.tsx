// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Keyboard pass in light theme, 2026-12-19: Rotate on an OAuth2 app replaced its client secret at one click (the
 * old secret stops working at once), and the button disabled itself while the request ran, so focus fell to the
 * page body. Rotate now asks first, like Delete; Cancel sends nothing and focus goes back to the button.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { renderWithProviders } from '@/test-utils';
import { OAuth2AppsTab } from '../OAuth2AppsTab';

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => { api.defaults.adapter = oldAdapter; vi.restoreAllMocks(); });

it('asks before rotating a secret; cancel sends nothing and returns focus', async () => {
  const post = vi.spyOn(api, 'post');
  const user = userEvent.setup();
  renderWithProviders(<OAuth2AppsTab />);
  const [rotate] = await screen.findAllByRole('button', { name: /^Rotate the secret of/ });
  rotate.focus();
  await user.keyboard('{Enter}');

  const dialog = await screen.findByRole('dialog', { name: 'Rotate client secret' });
  expect(dialog).toHaveTextContent(/stops working at once/);
  expect(post).not.toHaveBeenCalled();

  await user.click(screen.getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(post).not.toHaveBeenCalled();
  await waitFor(() => expect(rotate).toHaveFocus());
});

it('rotates only after the confirm button', async () => {
  const post = vi.spyOn(api, 'post');
  const user = userEvent.setup();
  renderWithProviders(<OAuth2AppsTab />);
  const [rotate] = await screen.findAllByRole('button', { name: /^Rotate the secret of/ });
  await user.click(rotate);
  await user.click(await screen.findByRole('button', { name: 'Rotate secret' }));
  await waitFor(() => expect(post).toHaveBeenCalledWith(expect.stringMatching(/\/oauth2\/apps\/.+\/rotate-secret$/)));
});

it('reads the list again after a rotation, so it shows the start of the new secret', async () => {
  const user = userEvent.setup();
  renderWithProviders(<OAuth2AppsTab />);
  const [rotate] = await screen.findAllByRole('button', { name: /^Rotate the secret of/ });
  const get = vi.spyOn(api, 'get');
  await user.click(rotate);
  await user.click(await screen.findByRole('button', { name: 'Rotate secret' }));
  await waitFor(() => expect(get).toHaveBeenCalledWith(expect.stringMatching(/\/oauth2\/apps\/?$/)));
});
