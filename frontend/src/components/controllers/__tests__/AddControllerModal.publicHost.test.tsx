// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The server asks before the lookup of an Omada controller's sites sends the login to a public address. */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError, type AxiosResponse } from 'axios';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useSiteStore } from '@/stores/siteStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import { AddControllerModal } from '../AddControllerModal';

vi.setConfig({ testTimeout: 30_000 });

/** The server's words (endpoints/controllers.py). */
const QUESTION = "This controller's host resolves to a PUBLIC address; its credentials would be sent there. Nothing was sent. Resubmit with confirm_public_host=true to allow a public-internet controller.";
const requests: { path: string; agreed: boolean }[] = [];

beforeEach(() => {
  requests.length = 0;
  // The server takes no controller without a site; here it is the one chosen in the header.
  useSiteStore.setState({ selectedSiteId: '22222222-2222-4222-8222-222222222222' });
  vi.spyOn(api, 'post').mockImplementation(async (path, _body, config) => {
    const agreed = (config?.params as { confirm_public_host?: boolean } | undefined)?.confirm_public_host === true;
    requests.push({ path, agreed });
    if (!agreed) {
      const response = { status: 409, data: { error: { code: 409, message: QUESTION, type: 'confirmation_required' } } } as AxiosResponse;
      throw new AxiosError('Conflict', 'ERR_BAD_REQUEST', undefined, null, response);
    }
    return { data: path.includes('probe') ? { remote_sites: [{ id: 'r1', name: 'Attic' }] } : { id: 'c1' } };
  });
});
afterEach(() => { vi.restoreAllMocks(); useSiteStore.setState({ selectedSiteId: null }); });

async function next() {
  const user = userEvent.setup();
  renderWithProviders(<AddControllerModal open onOpenChange={() => {}} />);
  await user.click(await screen.findByRole('combobox', { name: /Controller type/ }));
  await user.click(await screen.findByRole('option', { name: /Omada/ }));
  await fillIn(user, screen.getByLabelText(/^Controller name/), 'Edge');
  await fillIn(user, screen.getByLabelText(/^Host/), '198.51.100.7');
  await fillIn(user, screen.getByLabelText(/^Username/), 'reader');
  await fillIn(user, screen.getByLabelText(/^Password/), 'made-up');
  await user.click(screen.getByRole('button', { name: 'Next' }));
  return { user, dialog: await screen.findByRole('alertdialog') };
}

it('shows the question, and one yes counts for the lookup and for adding it', async () => {
  const { user, dialog } = await next();
  expect(dialog).toHaveTextContent('Nothing was sent.');
  expect(dialog).not.toHaveTextContent('confirm_public_host');
  await user.click(within(dialog).getByRole('button', { name: 'Continue' }));
  expect(await screen.findByText('Attic')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Add controller' }));
  await waitFor(() => expect(requests).toHaveLength(3));
  expect(requests).toEqual([
    { path: '/controllers/probe-remote-sites', agreed: false },
    { path: '/controllers/probe-remote-sites', agreed: true },
    { path: '/controllers/', agreed: true },
  ]);
});

it('stays on the form after a no, and says that nothing was sent', async () => {
  const { user, dialog } = await next();
  await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  expect(await screen.findByText('The login was not sent, so the sites were not read.')).toBeInTheDocument();
  expect(screen.getByLabelText(/^Host/)).toHaveValue('198.51.100.7');
  expect(requests).toHaveLength(1);
});
