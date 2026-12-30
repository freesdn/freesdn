// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Add gateway page started with certificate verification off and said nothing about it, while the API's own
 * default is on and the Add dialog warns. It also left the Firewall page's list unrefreshed after an add, and saved
 * another name than the one it showed. API calls are doubles.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import AddGatewayPage from '../AddGatewayPage';
import { gatewayApi, systemApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

// Whole pages and dialogs are filled in: more than the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: { testConnection: vi.fn(), create: vi.fn() }, systemApi: { getSyncIntervals: vi.fn() } };
});

const testConnection = vi.mocked(gatewayApi.testConnection);
const create = vi.mocked(gatewayApi.create);
const getSyncIntervals = vi.mocked(systemApi.getSyncIntervals);

beforeEach(() => {
  vi.clearAllMocks();
  testConnection.mockResolvedValue({ data: { success: true, message: 'ok', hostname: 'edge-fw-01' } } as never);
  create.mockResolvedValue({ data: { id: 'new-gateway' } } as never);
  getSyncIntervals.mockRejectedValue(new Error('404'));
});

async function fillCredentials(user: ReturnType<typeof userEvent.setup>) {
  const view = renderWithProviders(<AddGatewayPage />, { initialPath: '/firewall/gateways/add' });
  await user.click(await screen.findByText('OPNsense'));
  await user.type(screen.getByLabelText('Host / IP address'), 'gateway.example.test');
  await user.type(screen.getByLabelText('API key'), 'fixture-key');
  await user.type(screen.getByLabelText('API secret'), 'fixture-secret');
  return view;
}

it('verifies the certificate unless it is turned off, and warns when it is', async () => {
  const user = userEvent.setup();
  await fillCredentials(user);
  const verify = screen.getByRole('switch', { name: 'Verify SSL certificate' });
  expect(verify).toBeChecked();
  expect(screen.queryByText(/Certificate verification is disabled/)).not.toBeInTheDocument();
  await user.click(verify);
  expect(screen.getByRole('alert')).toHaveTextContent(/Certificate verification is disabled/);
  await user.click(verify);
  await user.click(screen.getByRole('button', { name: /Next/ }));
  await user.click(await screen.findByRole('button', { name: /Test connection/ }));
  await waitFor(() => expect(testConnection).toHaveBeenCalledWith(expect.objectContaining({ verify_ssl: true }), false));
});

it('saves the name it shows, and the Firewall page reads its lists again', async () => {
  const user = userEvent.setup();
  const { queryClient } = await fillCredentials(user);
  const invalidate = vi.spyOn(queryClient, 'invalidateQueries');
  await user.click(screen.getByRole('button', { name: /Next/ }));
  await user.click(await screen.findByRole('button', { name: /Test connection/ }));
  await screen.findByText('edge-fw-01');
  await user.click(screen.getByRole('button', { name: /Next/ }));
  const shown = (await screen.findByLabelText('Gateway name')).getAttribute('placeholder');
  expect(shown).toBe('OPNsense - edge-fw-01');
  await user.click(screen.getByRole('button', { name: /Add gateway/ }));
  await waitFor(() => expect(create).toHaveBeenCalledWith(expect.objectContaining({ name: shown }), false));
  await waitFor(() => {
    const keys = invalidate.mock.calls.map(([filter]) => filter?.queryKey?.[0]);
    expect(keys).toEqual(expect.arrayContaining(['gateways', 'fw-gateways', 'fw-gateways-summary']));
  });
});

it.each([
  ['an older server', null, /unless the server is set up differently/, 'Every 60s'],
  ['a server that tells its minimum', { controller_min_seconds: 600, gateway_min_seconds: 1800 }, /shortest interval is 1,800 seconds \(30m\)/, 'Every 1800s'],
])('says what becomes of a short sync interval: %s', async (_name, floors, help, summary) => {
  if (floors) getSyncIntervals.mockResolvedValue({ data: floors } as never);
  const user = userEvent.setup();
  await fillCredentials(user);
  await user.click(screen.getByRole('button', { name: /Next/ }));
  await user.click(await screen.findByRole('button', { name: /Test connection/ }));
  await screen.findByText('edge-fw-01');
  await user.click(screen.getByRole('button', { name: /Next/ }));
  expect(await screen.findByText(help)).toBeInTheDocument();
  const box = screen.getByRole('spinbutton');
  await user.clear(box);
  await user.type(box, '60');
  await user.tab();
  expect(screen.getByText(summary)).toBeInTheDocument();
});

it('ties a wrong address to its field and says which step this is', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AddGatewayPage />, { initialPath: '/firewall/gateways/add' });
  const current = () => document.querySelectorAll('[aria-current="step"]');
  expect(current()).toHaveLength(1);
  expect(current()[0]).toHaveTextContent('Platform');
  await user.click(await screen.findByText('OPNsense'));
  expect(current()[0]).toHaveTextContent('Credentials');
  const host = screen.getByLabelText('Host / IP address');
  expect(host).toBeValid();
  await user.type(host, 'gateway_:x');
  expect(host).toBeInvalid();
  expect(host).toHaveAccessibleDescription(/Invalid host/);
});

it('announces the answer of the connection test', async () => {
  const user = userEvent.setup();
  testConnection.mockResolvedValue({ data: { success: false, message: 'No answer from the box' } } as never);
  await fillCredentials(user);
  await user.click(screen.getByRole('button', { name: /Next/ }));
  const said = screen.getByRole('status');
  expect(said).toBeEmptyDOMElement();
  await user.click(await screen.findByRole('button', { name: /Test connection/ }));
  await waitFor(() => expect(said).toHaveTextContent('No answer from the box'));
});
