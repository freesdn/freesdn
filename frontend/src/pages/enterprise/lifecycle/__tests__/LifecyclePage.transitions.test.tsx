// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Decommissioned is final: the state machine has no way out of it. Decommissioning asks first and
 * says so, for one device and for a selection. Also: Cancel in the Transition dialog only closes it,
 * a device skipped for its state is not called "no access", and the list reads up to the API's page
 * limit and says when there are more devices than it read.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import LifecyclePage from '../LifecyclePage';
import { devicesApi, enterpriseApi } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  devicesApi: { getAll: vi.fn() },
  enterpriseApi: { getLifecycleHistory: vi.fn(), transitionLifecycle: vi.fn() },
}));

const device = (id: string, name: string, lifecycle_state: string) => ({
  id, name, lifecycle_state, ip_address: null, device_type: 'switch', lifecycle_changed_at: null, lifecycle_error: null,
});

const devices = [
  device('d-1', 'Core switch', 'managed'),
  device('d-2', 'Old AP', 'offline'),
  device('d-3', 'New camera', 'discovered'),
];

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(devicesApi.getAll).mockResolvedValue({ data: { items: devices, total: 3, page: 1, per_page: 500 } } as never);
  vi.mocked(enterpriseApi.getLifecycleHistory).mockResolvedValue({ data: [] } as never);
  vi.mocked(enterpriseApi.transitionLifecycle).mockResolvedValue({ data: {} } as never);
});

function renderPage() {
  const user = userEvent.setup();
  renderWithProviders(<LifecyclePage />, { initialPath: '/lifecycle', routePath: '/lifecycle' });
  return user;
}

const rowOf = (name: string) => screen.getByText(name).closest('tr') as HTMLElement;

async function select(user: ReturnType<typeof userEvent.setup>, ...names: string[]) {
  await screen.findByText(names[0]);
  for (const name of names) await user.click(within(rowOf(name)).getByRole('checkbox'));
}

describe('LifecyclePage bulk decommission', () => {
  it('asks first, names the devices it reaches and says it is final; Cancel sends nothing', async () => {
    const user = renderPage();
    await select(user, 'Core switch', 'Old AP', 'New camera');
    await user.click(await screen.findByRole('button', { name: 'Decommission' }));

    const dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByText('Decommission 2 devices?')).toBeInTheDocument();
    expect(within(dialog).getByText(/cannot be undone/i)).toBeInTheDocument();
    expect(within(dialog).getByText('Core switch')).toBeInTheDocument();
    expect(within(dialog).getByText('Old AP')).toBeInTheDocument();
    // A discovered device cannot be decommissioned: it is not among those affected.
    expect(within(dialog).queryByText('New camera')).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    expect(enterpriseApi.transitionLifecycle).not.toHaveBeenCalled();

    // The selection is kept after Cancel, and confirming sends the two it named.
    await user.click(screen.getByRole('button', { name: 'Decommission' }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Decommission' }));
    await waitFor(() => expect(enterpriseApi.transitionLifecycle).toHaveBeenCalledTimes(2));
    expect(vi.mocked(enterpriseApi.transitionLifecycle).mock.calls.map((c) => c[0]).sort()).toEqual(['d-1', 'd-2']);
    expect(await screen.findByText(/1 skipped: not possible from its current state/)).toBeInTheDocument();
    expect(screen.queryByText(/no access/)).not.toBeInTheDocument();
  });

  it('asks nothing when no selected device can be decommissioned, and says why', async () => {
    const user = renderPage();
    await select(user, 'New camera');
    await user.click(await screen.findByRole('button', { name: 'Decommission' }));
    expect(await screen.findByText(/1 skipped: not possible from its current state/)).toBeInTheDocument();
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(enterpriseApi.transitionLifecycle).not.toHaveBeenCalled();
  });
});

describe('LifecyclePage Transition dialog', () => {
  async function openTransition(name: string) {
    const user = renderPage();
    await screen.findByText(name);
    await user.click(within(rowOf(name)).getByRole('button', { name: /Transition/ }));
    return { user, dialog: await screen.findByRole('dialog') };
  }

  it('says that Decommissioned is final and asks before it sends it', async () => {
    const { user, dialog } = await openTransition('Core switch');
    await user.click(within(dialog).getByRole('combobox'));
    await user.click(await screen.findByRole('option', { name: 'Decommissioned' }));
    expect(within(dialog).getByText(/cannot be undone/i)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Decommission' }));
    await waitFor(() =>
      expect(enterpriseApi.transitionLifecycle).toHaveBeenCalledWith('d-1', { to_state: 'decommissioned', trigger: 'user_action' }),
    );
  });

  it('only closes on Cancel: the History dialog does not open in its place', async () => {
    const { user, dialog } = await openTransition('Core switch');
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByText('Transition device state')).not.toBeInTheDocument());
    expect(screen.queryByText(/Lifecycle history/)).not.toBeInTheDocument();
  });
});

describe('LifecyclePage reads', () => {
  it('asks for the largest page and says when there are more devices than it read', async () => {
    vi.mocked(devicesApi.getAll).mockResolvedValue({ data: { items: devices, total: 720 } } as never);
    renderPage();
    await screen.findByText('Core switch');
    expect(vi.mocked(devicesApi.getAll).mock.calls[0][0]).toMatchObject({ per_page: 500 });
    expect(screen.getByText(/^Showing 3 of 720\./)).toBeInTheDocument();
  });

  it('gives the whole reason of a failed adoption', async () => {
    const error = 'The device refused the sign-in: the user "admin" is locked for 300 seconds after five wrong passwords';
    vi.mocked(enterpriseApi.getLifecycleHistory).mockResolvedValue({ data: [
      { id: 'h1', device_id: 'd-1', from_state: 'discovered', to_state: 'managed', trigger: 'ztp', created_at: '2026-12-01T00:00:00Z', details: { error, adopted_by_hand: true } },
    ] } as never);
    const user = renderPage();
    await screen.findByText('Core switch');
    await user.click(within(rowOf('Core switch')).getByRole('button', { name: /History/ }));
    expect(await screen.findByText(`Error: ${error} · Adopted by hand: true`)).toBeInTheDocument();
  });

  it('shows a history that failed to load as an error, not as an empty one', async () => {
    vi.mocked(enterpriseApi.getLifecycleHistory).mockRejectedValue(new Error('503'));
    const user = renderPage();
    await screen.findByText('Core switch');
    await user.click(within(rowOf('Core switch')).getByRole('button', { name: /History/ }));
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByRole('button', { name: /Retry|Try again/i })).toBeInTheDocument();
  });
});

it('draws an arrow only where the change exists', async () => {
  renderPage();
  await screen.findByText('Core switch');
  const arrowBefore = (name: string) => {
    const button = screen.getAllByRole('button', { name: new RegExp(`^${name}`) }).find((b) => b.hasAttribute('aria-pressed'))!;
    return button.previousElementSibling !== null;
  };
  expect(['Discovered', 'Adopting', 'Provisioning', 'Managed', 'Updating', 'Offline', 'Error', 'Decommissioned', 'Ignored'].filter(arrowBefore))
    .toEqual(['Adopting', 'Provisioning', 'Managed', 'Updating', 'Error', 'Decommissioned']);
});

it('offers no change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: { id: 'u-1', email: 'viewer@example.com', is_superuser: false, permissions: ['device:read', 'config:read'] } as unknown as User });
  try {
    const user = renderPage();
    await screen.findByText('Core switch');
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    for (const button of screen.getAllByRole('button', { name: /^Transition / })) expect(button).toBeDisabled();
    await user.click(within(rowOf('Core switch')).getByRole('button', { name: /^History of / }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
  } finally {
    useAuthStore.setState({ user: before });
  }
});
