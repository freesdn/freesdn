// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The result of a connection test speaks of the values it was run with. Five dialogs went on showing "Connected" after
 * the address was changed, or took the answer that came back after the change for the new address.
 */
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent, { type UserEvent } from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { AddDeviceDialog } from '@/components/cameras/AddDeviceDialog';
import AddGatewayPage from '@/pages/firewall/AddGatewayPage';
import { AddHypervisorDialog } from '@/pages/hypervisor/components/dialogs/AddHypervisorDialog';
import { AddTrueNASDialog } from '@/pages/storage/AddTrueNASDialog';
import { fakeApi } from '@/pages/voip/__tests__/fakeApi';
import PBXPage from '@/pages/voip/PBXPage';
import { fillIn, renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 30_000 });

const ONE = '192.0.2.21';
const OTHER = '192.0.2.22';
let answer: (body: unknown) => void = () => {};
/** Every POST waits here until the test answers it. */
const { writes } = fakeApi(({ method }) => (method === 'POST' ? new Promise((resolve) => { answer = resolve; }) : undefined));
const reply = async (body: unknown) => { await act(async () => { answer(body); await Promise.resolve(); }); };
const sent = (n: number) => waitFor(() => expect(writes()).toHaveLength(n));

let user: UserEvent;
beforeEach(() => { user = userEvent.setup(); });
const retype = async (field: HTMLElement, text: string) => { await user.clear(field); await fillIn(user, field, text); };

const dialogs: [string, () => Promise<HTMLElement>, RegExp][] = [
  ['hypervisor', async () => {
    renderWithProviders(<AddHypervisorDialog open onOpenChange={() => {}} />);
    await fillIn(user, await screen.findByLabelText(/token id/i), 'root@pam!t');
    await fillIn(user, screen.getByLabelText(/token secret/i), 'made-up');
    return screen.getByLabelText(/^host/i);
  }, /connection successful/i],
  ['TrueNAS', async () => {
    renderWithProviders(<AddTrueNASDialog open onOpenChange={() => {}} />);
    await fillIn(user, await screen.findByLabelText('API key'), '3-abc');
    return screen.getByPlaceholderText('truenas.lan or 100.x.y.z');
  }, /^connection ok/i],
  ['PBX', async () => {
    renderWithProviders(<PBXPage />, { initialPath: '/voip/pbx' });
    await user.click((await screen.findAllByRole('button', { name: 'Add PBX' }))[0]);
    return screen.findByRole('textbox', { name: 'IP address / hostname' });
  }, /it answered/i],
  ['camera', async () => {
    renderWithProviders(<AddDeviceDialog open onOpenChange={() => {}} />);
    await fillIn(user, await screen.findByLabelText('Password'), 'made-up');
    return screen.getByRole('textbox', { name: 'NVR / camera IP address' });
  }, /it answered/i],
];

it.each(dialogs)('%s: the result goes with the values it was run with, also when it comes late', async (_name, open, said) => {
  const host = await open();
  await fillIn(user, host, ONE);
  const button = screen.getByRole('button', { name: /^test( connection)?$/i });
  await user.click(button);
  await sent(1);
  const good = { success: true, status: 'success', message: 'It answered', device_name: 'It answered' };
  await reply(good);
  expect(await screen.findByText(said)).toBeInTheDocument();

  // Another address: the result is not about it.
  await retype(host, OTHER);
  expect(screen.queryByText(said)).not.toBeInTheDocument();

  // Its own test is still running when the address changes again.
  await user.click(button);
  await sent(2);
  await retype(host, ONE.replace('21', '23'));
  await reply(good);
  await waitFor(() => expect(button).toBeEnabled());
  expect(screen.queryByText(said)).not.toBeInTheDocument();
});

it('gateway: a result that arrives after going back does not open the way for another address', async () => {
  renderWithProviders(<AddGatewayPage />, { initialPath: '/firewall/gateways/add' });
  await user.click(await screen.findByText('pfSense'));
  await fillIn(user, screen.getByLabelText('Host / IP address'), ONE);
  await fillIn(user, screen.getByLabelText('API key'), 'made-up');
  await user.click(screen.getByRole('button', { name: /next/i }));
  await user.click(await screen.findByRole('button', { name: /test connection/i }));
  await sent(1);
  await user.click(screen.getByRole('button', { name: /back/i }));
  await retype(await screen.findByLabelText('Host / IP address'), OTHER);
  await reply({ success: true, message: 'It answered', hostname: 'the-first-one' });
  await user.click(screen.getByRole('button', { name: /next/i }));

  expect(await screen.findByRole('button', { name: /test connection/i })).toBeEnabled();
  expect(screen.queryByText('It answered')).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: /next/i })).toBeDisabled();
});

it('camera: channels of one recorder are not offered for the address of another', async () => {
  renderWithProviders(<AddDeviceDialog open onOpenChange={() => {}} />);
  const host = await screen.findByRole('textbox', { name: 'NVR / camera IP address' });
  await fillIn(user, host, ONE);
  await fillIn(user, screen.getByLabelText('Password'), 'made-up');
  const discover = screen.getByRole('button', { name: 'Discover channels' });
  await user.click(discover);
  await sent(1);
  await retype(host, OTHER);
  await reply({ device_type: 'nvr', nvr: { name: 'The first recorder' }, channels: [{ channel_id: 1, name: 'Gate', enabled: true, online: true, source_ip: ONE }] });
  await waitFor(() => expect(discover).toBeEnabled());
  expect(screen.queryByText('Gate')).not.toBeInTheDocument();
  expect(within(screen.getByRole('dialog')).getByDisplayValue(OTHER)).toBeInTheDocument();
});
