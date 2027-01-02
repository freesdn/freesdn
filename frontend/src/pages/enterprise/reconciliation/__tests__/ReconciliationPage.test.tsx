// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Drift and remediation are records only (project decision, 2026-12-10): the page says so and points to the gateway
 * pages, and Auto-remediate, which every remediation refuses, cannot be switched on. The run covers what the page
 * shows (the site in the header), the list says when it is cut, and a config read that failed is not "no config".
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import ReconciliationPage from '../ReconciliationPage';
import { devicesApi, enterpriseApi } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  devicesApi: { getAll: vi.fn() },
  enterpriseApi: {
    getDeviceConfig: vi.fn(), getResolvedConfig: vi.fn(), triggerReconcile: vi.fn(), updateDeviceConfigSettings: vi.fn(),
  },
}));

const config = {
  device_id: 'd-1', desired_config: {}, pushed_config: {}, running_config: {}, device_overrides: {}, has_drift: false,
  drift_details: null, auto_remediate: false, push_result: 'failed', config_version: 3, pushed_at: null, running_synced_at: null,
};
const notFound = (detail: string) => Object.assign(new Error('404'), { response: { status: 404, data: { detail } } });

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(devicesApi.getAll).mockResolvedValue({
    data: { items: [{ id: 'd-1', name: 'Core switch', device_type: 'switch' }], total: 1 },
  } as never);
  vi.mocked(enterpriseApi.getDeviceConfig).mockResolvedValue({ data: config } as never);
  vi.mocked(enterpriseApi.getResolvedConfig).mockResolvedValue({ data: { template_chain: [], resolved_config: {} } } as never);
  vi.mocked(enterpriseApi.triggerReconcile).mockResolvedValue({ data: { total: 1 } } as never);
});

function renderPage() {
  const user = userEvent.setup();
  renderWithProviders(<ReconciliationPage />, { initialPath: '/reconciliation', routePath: '/reconciliation' });
  return user;
}

async function inspect() {
  const user = renderPage();
  await screen.findByText('Core switch');
  await user.click(screen.getByRole('button', { name: /Inspect/ }));
  return { user, dialog: await screen.findByRole('dialog') };
}

describe('ReconciliationPage', () => {
  it('says it changes no device and points to Orchestration', async () => {
    renderPage();
    const note = await screen.findByRole('note');
    expect(note).toHaveTextContent(/nothing on this page reads or changes a device/);
    expect(within(note).getByRole('link', { name: /Orchestration/ })).toHaveAttribute('href', '/firewall/orchestration');
  });

  it('does not let auto-remediate be switched on, and lets a stored one be switched off', async () => {
    const { dialog } = await inspect();
    expect(await within(dialog).findByRole('switch', { name: 'Auto-remediate' })).toBeDisabled();
    expect(within(dialog).getByText(/cannot apply a whole configuration/)).toBeInTheDocument();
    expect(within(dialog).getByText('Push: Failed')).toBeInTheDocument();
    expect(within(dialog).queryByText(/The last push failed/)).toBeNull();
  });

  it('says why the last push failed', async () => {
    vi.mocked(enterpriseApi.getDeviceConfig).mockResolvedValue({ data: { ...config, push_error: 'The switch refused the login.' } } as never);
    const { dialog } = await inspect();
    expect(await within(dialog).findByText('The last push failed: The switch refused the login.')).toBeInTheDocument();
  });

  it('switches a stored auto-remediate off', async () => {
    vi.mocked(enterpriseApi.getDeviceConfig).mockResolvedValue({ data: { ...config, auto_remediate: true } } as never);
    vi.mocked(enterpriseApi.updateDeviceConfigSettings).mockResolvedValue({ data: {} } as never);
    const { user, dialog } = await inspect();
    await user.click(await within(dialog).findByRole('switch', { name: 'Auto-remediate' }));
    await waitFor(() => expect(enterpriseApi.updateDeviceConfigSettings).toHaveBeenCalledWith('d-1', { auto_remediate: false }));
  });

  it('names the device in the inspector', async () => {
    const { dialog } = await inspect();
    expect(within(dialog).getByText(/Core switch/)).toBeInTheDocument();
  });

  it('says there is no config entry only when the server says so', async () => {
    vi.mocked(enterpriseApi.getDeviceConfig).mockRejectedValue(notFound('Device config not found: the device may not be provisioned yet'));
    const { dialog } = await inspect();
    expect(await within(dialog).findByText('No config entry found for this device.')).toBeInTheDocument();
    expect(within(dialog).getByText('No template applies to this device.')).toBeInTheDocument();
  });

  it('shows what the templates give a device without a config entry', async () => {
    vi.mocked(enterpriseApi.getDeviceConfig).mockRejectedValue(notFound('Device config not found'));
    vi.mocked(enterpriseApi.getResolvedConfig).mockResolvedValue({
      data: { template_chain: ['[org] Baseline'], resolved_config: { ntp_server: '192.0.2.1' } },
    } as never);
    const { dialog } = await inspect();
    expect(await within(dialog).findByText('[org] Baseline')).toBeInTheDocument();
    expect(within(dialog).getByText(/192\.0\.2\.1/)).toBeInTheDocument();
  });

  it.each([
    ['nothing recorded', {}, 'Nothing to compare'],
    ['a recorded configuration', { running_config: { ntp_server: '192.0.2.1' } }, 'Compliant'],
  ])('with %s it says "%s"', async (_name, more, label) => {
    vi.mocked(enterpriseApi.getDeviceConfig).mockResolvedValue({ data: { ...config, ...(more as object) } } as never);
    const { dialog } = await inspect();
    expect(await within(dialog).findByText(label as string)).toBeInTheDocument();
    expect(within(dialog).queryByText(label === 'Compliant' ? 'Nothing to compare' : 'Compliant')).not.toBeInTheDocument();
  });

  it.each([
    ['not_checked', { running_config: { ntp_server: '192.0.2.1' } }, 'Nothing to compare'],
    ['compliant', {}, 'Compliant'],
    ['drifted', { has_drift: true }, 'Drift detected'],
  ])('takes the word of the server when it says "%s"', async (drift_check, more, label) => {
    vi.mocked(enterpriseApi.getDeviceConfig).mockResolvedValue({ data: { ...config, ...(more as object), drift_check } } as never);
    const { dialog } = await inspect();
    expect(await within(dialog).findByText(label)).toBeInTheDocument();
    expect(within(dialog).queryAllByText(/^(Nothing to compare|Compliant|Drift detected)$/)).toHaveLength(1);
  });

  it('marks a dismissed drift as dismissed', async () => {
    vi.mocked(enterpriseApi.getDeviceConfig).mockResolvedValue({ data: { ...config, has_drift: true, drift_acknowledged: true } } as never);
    const { dialog } = await inspect();
    expect(await within(dialog).findByText('Drift detected')).toBeInTheDocument();
    expect(within(dialog).getByText('Dismissed')).toBeInTheDocument();
  });

  it('says when the state shown could not be read again', async () => {
    // After "off" was saved and the next read failed, the switch stood at "on" without a word.
    vi.mocked(enterpriseApi.getDeviceConfig).mockResolvedValueOnce({ data: { ...config, auto_remediate: true } } as never).mockRejectedValue(new Error('503'));
    vi.mocked(enterpriseApi.updateDeviceConfigSettings).mockResolvedValue({ data: {} } as never);
    const { user, dialog } = await inspect();
    await user.click(await within(dialog).findByRole('switch'));
    expect(await within(dialog).findByRole('button', { name: /Try again|Retry/i })).toBeInTheDocument();
  });

  it('shows a config read that failed as an error', async () => {
    vi.mocked(enterpriseApi.getDeviceConfig).mockRejectedValue(new Error('503'));
    const { dialog } = await inspect();
    expect(await within(dialog).findByRole('button', { name: /Try again|Retry/i })).toBeInTheDocument();
    expect(within(dialog).queryByText('No config entry found for this device.')).not.toBeInTheDocument();
  });

  it('checks the selected site, not the whole organization, and says so on the button', async () => {
    useSiteStore.setState({ selectedSiteId: 'site-1' });
    const user = renderPage();
    await screen.findByText('Core switch');
    expect(screen.queryByRole('button', { name: 'Reconcile all' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Reconcile this site' }));
    await waitFor(() => expect(enterpriseApi.triggerReconcile).toHaveBeenCalledWith({ scope: 'site', scope_id: 'site-1' }));
  });

  it('asks for the largest page and says when the list is cut', async () => {
    vi.mocked(devicesApi.getAll).mockResolvedValue({ data: { items: [{ id: 'd-1', name: 'Core switch' }], total: 640 } } as never);
    renderPage();
    await screen.findByText('Core switch');
    expect(vi.mocked(devicesApi.getAll).mock.calls[0][0]).toMatchObject({ per_page: 500 });
    expect(screen.getByText(/Showing 1 of 640/)).toBeInTheDocument();
  });
});

it('offers no change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: { id: 'u-1', email: 'viewer@example.com', is_superuser: false, permissions: ['device:read', 'config:read'] } as unknown as User });
  try {
    vi.mocked(enterpriseApi.getDeviceConfig).mockResolvedValue({ data: { ...config, auto_remediate: true } } as never);
    const user = renderPage();
    await screen.findByText('Core switch');
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    for (const name of [/^Reconcile Core switch$/, 'Reconcile all']) expect(screen.getByRole('button', { name })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: /^Inspect / }));
    expect(await within(await screen.findByRole('dialog')).findByRole('switch', { name: 'Auto-remediate' })).toBeDisabled();
  } finally {
    useAuthStore.setState({ user: before });
  }
});
