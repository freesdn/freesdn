// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Five deletes on a MikroTik router: asked without `confirmed`, the server reads the router first and says what the
 * delete may cut off (adapter_mikrotik_reach.py `_DELETES`, E1571). The page sent `confirmed` at once, so nobody saw it.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError, AxiosHeaders } from 'axios';

import PendingChangesPage from '../PendingChangesPage';
import { controllersApi } from '@/lib/api/controllers';
import { gatewayVpnApi } from '@/lib/api/gatewayVpn';
import { listDeviceChanges } from '@/lib/api/pendingChanges';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api/controllers', () => ({ controllersApi: { getAll: vi.fn() } }));
vi.mock('@/lib/api/gateway', () => ({
  gatewayApi: { getAll: vi.fn().mockResolvedValue({ data: { items: [{ id: 'm1', name: 'Edge router', vendor: 'mikrotik' }], total: 1 } }) },
}));
vi.mock('@/lib/api/gatewayVpn', () => ({
  gatewayVpnApi: { listPendingChanges: vi.fn(), discardChange: vi.fn(), applyChange: vi.fn() },
}));
vi.mock('@/lib/api/pendingChanges', async () => ({
  ...(await vi.importActual<typeof import('@/lib/api/pendingChanges')>('@/lib/api/pendingChanges')),
  listDeviceChanges: vi.fn(),
}));

const apply = vi.mocked(gatewayVpnApi.applyChange);
const ROUTE = 'mikrotik.routing.static_route';
const question = `${ROUTE} (delete) could cut FreeSDN off from this router: it answers FreeSDN by this route. Nothing was changed`;
const busy = 'The router is busy with another task. The change was not sent to it; try again in a few seconds.';
const refused = (status: number, message: string, type = 'conflict') => new AxiosError('Request failed', 'ERR', { headers: new AxiosHeaders() }, undefined, {
  status, statusText: '', headers: {}, config: { headers: new AxiosHeaders() }, data: { error: { code: status, type, message } },
});
const asks = () => refused(409, `${question}; re-apply the change with confirmed=true to proceed`, 'confirmation_required');
const row = (id: string, feature: string, target_id: string) => ({
  id, controller_id: 'm1', site_id: 's1', omada_site_id: null, feature, operation: 'delete', status: 'pending', target_id, payload: {},
  notes: null, created_at: '2026-12-26T08:00:00Z', failure_reason: null, requires_confirmation: true,
});
const open = (...rows: object[]) => {
  vi.mocked(listDeviceChanges).mockResolvedValue({ data: rows } as never);
  renderWithProviders(<PendingChangesPage />, { initialPath: '/gateway/pending?controller=m1' });
  return userEvent.setup();
};
const openDialog = async (user: ReturnType<typeof userEvent.setup>, which = 0) => {
  await user.click((await screen.findAllByRole('button', { name: /^Apply / }))[which]);
  return screen.findByRole('alertdialog');
};
const sent = () => apply.mock.calls.map(([id, body]) => [id, body.confirmed]);

beforeEach(() => {
  vi.clearAllMocks();
  apply.mockReset();
  localStorage.clear();
  sessionStorage.clear();
  vi.mocked(controllersApi.getAll).mockResolvedValue({ data: { items: [] } } as never);
});

it.each([
  'mikrotik.firewall.filter_rule', 'mikrotik.firewall.nat_rule', 'mikrotik.firewall.address_list',
  'mikrotik.routing.static_route', 'mikrotik.interfaces.bridge_vlan',
])('%s: asks the router with one click, then takes the typed word for its answer', async (feature) => {
  let answer: (reason: unknown) => void = () => {};
  apply.mockImplementationOnce(() => new Promise((_, reject) => { answer = reject; })).mockResolvedValueOnce({ data: { ...row('r1', feature, '*7'), status: 'applied' } } as never);
  const user = open(row('r1', feature, '*7'));
  const dialog = await openDialog(user);
  expect(dialog).toHaveTextContent(/Nothing is changed by this.*up to 30 seconds/);
  expect(dialog).not.toHaveTextContent('This sends the change');
  expect(within(dialog).queryByRole('textbox')).not.toBeInTheDocument();

  const check = within(dialog).getByRole('button', { name: 'Check on the router' });
  fireEvent.click(check);
  fireEvent.click(check);
  expect(await within(dialog).findByRole('button', { name: 'Checking on the router…' })).toBeDisabled();
  expect(within(dialog).getByRole('status')).toHaveTextContent('Checking on the router…');
  expect(sent()).toEqual([['r1', false]]);

  answer(asks());
  const asked = await within(dialog).findByRole('alert');
  expect(asked).toHaveTextContent(question);
  await waitFor(() => expect(asked).toHaveFocus());
  const confirm = within(dialog).getByRole('button', { name: 'Apply' });
  expect(confirm).toBeDisabled();
  await user.type(within(dialog).getByRole('textbox', { name: /apply it anyway.*APPLY/ }), 'APPLY');
  await user.click(confirm);
  await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
  expect(sent()).toEqual([['r1', false], ['r1', true]]);
}, 20_000);

it('can be tried again when the router was busy, and asks again when it is opened again', async () => {
  apply.mockRejectedValueOnce(refused(503, busy)).mockRejectedValue(asks());
  const user = open(row('r1', ROUTE, '*7'));
  let dialog = await openDialog(user);
  await user.click(within(dialog).getByRole('button', { name: 'Check on the router' }));
  const said = await within(dialog).findByRole('alert');
  expect(said).toHaveTextContent('Nothing was changed');
  expect(said).toHaveTextContent(busy);
  await user.click(within(dialog).getByRole('button', { name: 'Check on the router' }));
  await within(dialog).findByText(question);
  expect(within(dialog).queryByText(busy)).not.toBeInTheDocument();
  await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());

  dialog = await openDialog(user);
  expect(within(dialog).queryByRole('textbox')).not.toBeInTheDocument();
  await user.click(within(dialog).getByRole('button', { name: 'Check on the router' }));
  await within(dialog).findByText(question);
  expect(sent()).toEqual([['r1', false], ['r1', false], ['r1', false]]);
}, 20_000);

it('shows a busy router only in the dialog of its own change', async () => {
  let answer: (reason: unknown) => void = () => {};
  apply.mockImplementationOnce(() => new Promise((_, reject) => { answer = reject; }));
  open(row('r1', ROUTE, '*7'), row('r2', ROUTE, '*8'));
  const [first, second] = await screen.findAllByRole('button', { name: /^Apply / });
  fireEvent.click(first);
  const dialog = await screen.findByRole('alertdialog');
  fireEvent.click(within(dialog).getByRole('button', { name: 'Check on the router' }));
  await waitFor(() => expect(apply).toHaveBeenCalledTimes(1));
  fireEvent.click(second);
  expect(await within(dialog).findByText('*8')).toBeInTheDocument();
  await act(async () => answer(refused(503, busy)));
  await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Check on the router' })).toBeEnabled());
  expect(within(dialog).queryByText(busy)).not.toBeInTheDocument();
}, 20_000);

it('says a refusal in the words of the server, and that nothing was changed', async () => {
  const sure = 'the router answers FreeSDN by this route, and has no other one for it: deleting it would cut FreeSDN off from the router.';
  apply.mockRejectedValue(refused(409, sure));
  const user = open(row('r1', ROUTE, '*7'));
  await user.click(within(await openDialog(user)).getByRole('button', { name: 'Check on the router' }));
  expect(await screen.findByText(sure)).toBeInTheDocument();
  expect(screen.getByText('Nothing was changed')).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
}, 20_000);

it('takes a success for what it is, and leaves every other delete as it is', async () => {
  apply.mockResolvedValue({ data: { ...row('r1', ROUTE, '*7'), status: 'applied' } } as never);
  const user = open(row('r1', ROUTE, '*7'), row('d1', 'mikrotik.dns.static', '*9'));
  await user.click(within(await openDialog(user)).getByRole('button', { name: 'Check on the router' }));
  expect(await screen.findByText('Change applied')).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());

  const dialog = await openDialog(user, 1);
  await user.type(within(dialog).getByRole('textbox', { name: /destructive.*APPLY/ }), 'APPLY');
  await user.click(within(dialog).getByRole('button', { name: 'Apply' }));
  await waitFor(() => expect(sent()).toEqual([['r1', false], ['d1', true]]));
}, 20_000);
