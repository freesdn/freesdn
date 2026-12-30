// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The host is a device that is there already, and an account that may not list the credentials. */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { credentialsApi, devicesApi, discoveryApi } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import AdoptDeviceDialog from '../AdoptDeviceDialog';

const HOST = { ip: '192.0.2.10', mac: '02:00:00:00:00:10', hostname: 'printer', driver_match: { driver_id: 'generic', driver_name: 'Generic', confidence: 90 } };
const known = (extra = {}) => ({ id: 'd-1', name: 'Front desk printer', ip_address: HOST.ip, mac_address: null, controller_id: null, external_id: null, ...extra });
const signIn = (permissions: string[]) =>
  useAuthStore.setState({ user: makeUser({ is_org_admin: false, role: 'custom', permissions }), isAuthenticated: true });
const devices = (...items: unknown[]) =>
  vi.spyOn(devicesApi, 'getAll').mockResolvedValue({ data: { items, total: items.length } } as never);
const onAdopted = vi.fn();
const show = () =>
  renderWithProviders(<AdoptDeviceDialog open device={HOST} siteId="s-1" onOpenChange={() => {}} onAdopted={onAdopted} />);

beforeEach(() => {
  vi.restoreAllMocks();
  onAdopted.mockReset();
  vi.spyOn(credentialsApi, 'list').mockResolvedValue({ data: [] } as never);
  vi.spyOn(discoveryApi, 'adoptDevice').mockResolvedValue({ data: { device_id: 'd-1' } } as never);
  signIn(['discovery:write', 'device:update', 'settings:read']);
});

it('gives the device at that address the MAC of the host, after a question', async () => {
  const user = userEvent.setup();
  // The search finds a longer address, too.
  devices(known(), known({ id: 'd-2', name: 'Other', ip_address: '192.0.2.100' }));
  show();
  expect(await screen.findByText(/192\.0\.2\.10 already belongs to Front desk printer at this site/)).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'This host is Front desk printer…' }));
  const question = await screen.findByRole('alertdialog', { name: 'Is this host Front desk printer?' });
  expect(discoveryApi.adoptDevice).not.toHaveBeenCalled();
  await user.click(within(question).getByRole('button', { name: 'Yes, same device' }));
  await waitFor(() => expect(discoveryApi.adoptDevice).toHaveBeenCalledWith({
    site_id: 's-1', ip_address: HOST.ip, mac_address: HOST.mac, name: 'Front desk printer', device_id: 'd-1',
  }));
  await waitFor(() => expect(onAdopted).toHaveBeenCalled());
});

it.each([
  ['the account may not change devices', ['discovery:write', 'settings:read'], {}],
  ['a controller reports the device', ['discovery:write', 'device:update', 'settings:read'], { controller_id: 'c-1' }],
  ['the device has another MAC address', ['discovery:write', 'device:update', 'settings:read'], { mac_address: '02:00:00:00:00:99' }],
])('names the device but offers no choice when %s', async (_why, permissions, extra) => {
  signIn(permissions);
  devices(known(extra));
  show();
  expect(await screen.findByText(/already belongs to Front desk printer/)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /This host is/ })).not.toBeInTheDocument();
});

it('adopts without a credential when the account may not list them', async () => {
  const user = userEvent.setup();
  signIn(['discovery:write']);
  devices();
  show();
  await user.click(await screen.findByText('Generic Tracked Device'));
  await user.click(screen.getByRole('button', { name: /Next/ }));
  expect(await screen.findByText(/Your account cannot see the stored credentials/)).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /Next/ }));
  await user.click(await screen.findByRole('button', { name: 'Adopt device' }));
  await waitFor(() => expect(discoveryApi.adoptDevice).toHaveBeenCalledWith(expect.objectContaining({ driver_id: 'generic', credential_id: undefined })));
  expect(credentialsApi.list).not.toHaveBeenCalled();
});

it('asks for a credential, except for a generic device', async () => {
  const user = userEvent.setup();
  devices();
  show();
  const next = () => user.click(screen.getByRole('button', { name: /Next/ }));
  await user.click(await screen.findByText('Hikvision ISAPI'));
  await next();
  await next();
  // Still on the credentials: this driver signs in to the device.
  expect(screen.getByText('No credentials found. Create a new one.')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /Back/ }));
  await user.click(await screen.findByText('Generic Tracked Device'));
  await next();
  expect(await screen.findByText(/The generic driver only lists the device/)).toBeInTheDocument();
  await next();
  expect(await screen.findByText('No credential')).toBeInTheDocument();
  await user.click(await screen.findByRole('button', { name: 'Adopt device' }));
  await waitFor(() => expect(discoveryApi.adoptDevice).toHaveBeenCalledWith(expect.objectContaining({ driver_id: 'generic', credential_id: undefined })));
});

it('saves a new credential once when the first try to adopt is refused', async () => {
  const user = userEvent.setup();
  signIn(['discovery:write', 'settings:read', 'settings:write']);
  devices();
  const create = vi.spyOn(credentialsApi, 'create').mockResolvedValue({ data: { id: 'cred-1' } } as never);
  vi.mocked(discoveryApi.adoptDevice).mockRejectedValueOnce(new Error('A device with this MAC address exists'));
  show();
  const next = () => user.click(screen.getByRole('button', { name: /Next/ }));
  await user.click(await screen.findByText('Hikvision ISAPI'));
  await next();
  await user.click(await screen.findByRole('tab', { name: 'Create new' }));
  await user.type(screen.getByLabelText('Username'), 'viewer');
  await user.type(screen.getByLabelText('Password'), 'not-a-real-one');
  await next();
  await user.click(await screen.findByRole('button', { name: 'Adopt device' }));
  await screen.findByText('A device with this MAC address exists');
  await user.click(screen.getByRole('button', { name: 'Adopt device' }));
  await waitFor(() => expect(discoveryApi.adoptDevice).toHaveBeenCalledTimes(2));
  expect(create).toHaveBeenCalledTimes(1);
  expect(discoveryApi.adoptDevice).toHaveBeenLastCalledWith(expect.objectContaining({ credential_id: 'cred-1' }));
});

it('says what is missing when it does not go on', async () => {
  // "Next" did nothing, without a word.
  const user = userEvent.setup();
  devices();
  show();
  await user.click(await screen.findByRole('button', { name: 'Next' }));
  expect(await screen.findByText('Please select a driver')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /MikroTik RouterOS/ }));
  await user.click(screen.getByRole('button', { name: 'Next' }));
  expect(screen.queryByText('Please select a credential')).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Next' }));
  expect(await screen.findByText('Please select a credential')).toBeInTheDocument();
});
