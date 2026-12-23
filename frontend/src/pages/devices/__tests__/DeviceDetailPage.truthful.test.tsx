// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The device page shows each port as the server reports it (it coloured the first N ports, N being the active count),
 * answers a reboot, names the type, and offers nothing that is always off.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';
import DeviceDetailPage from '../DeviceDetailPage';

const notify = vi.hoisted(() => ({ toast: vi.fn() }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: notify.toast }) }));

const oldAdapter = api.defaults.adapter;
let device: Record<string, unknown>;
let ports: { port_number: number; status: string }[] | null;

beforeEach(() => {
  notify.toast.mockClear();
  device = {
    id: 'd-1', name: 'sw-core', device_type: 'switch', model: 'S24', manufacturer: 'omada', mac_address: '00:11:22:33:44:55',
    ip_address: '10.0.0.2', firmware_version: '1.0', serial_number: null, status: 'online', is_active: true, is_managed: true,
    uptime_seconds: 60, cpu_usage_percent: null, memory_usage_percent: null, controller_id: null, credential_id: null,
    driver_id: null, discovery_method: null, site_id: 's-1', location: null, floor: null, room: null, notes: null,
    connection_type: 'wired', vlan_id: null, port_count: 4, active_port_count: 2, client_count: 0, last_seen: null,
    created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z', external_id: null, metadata: {}, capabilities: {},
  };
  ports = [
    { port_number: 1, status: 'down' }, { port_number: 2, status: 'up' },
    { port_number: 9, status: 'up' }, { port_number: 10, status: 'disabled' },
  ];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    const make = (data: unknown, status = 200) => ({ config, data, status, statusText: '', headers: {} }) as AxiosResponse;
    if (/\/ports$/.test(url)) {
      if (ports) return make(ports.map((p) => ({ id: `p-${p.port_number}`, device_id: 'd-1', name: null, enabled: true, ...p })));
      throw Object.assign(new Error('500'), { isAxiosError: true, config, response: make({ detail: 'The server failed' }, 500) });
    }
    if (/\/reboot/.test(url)) return make({ success: true, message: 'Reboot command sent', device_id: 'd-1' });
    if (url.endsWith('/devices/d-1')) return make(device);
    return make({ items: [], total: 0 });
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const open = (tab = '') =>
  renderWithProviders(<DeviceDetailPage />, { initialPath: `/devices/d-1${tab}`, routePath: '/devices/:deviceId/:tab?' });

describe('DeviceDetailPage', () => {
  it('colours the ports that are up, by their own number', async () => {
    open('/ports');
    expect(await screen.findByText('9')).toHaveClass('bg-success');
    expect(screen.getByText('2', { selector: '[tabindex]' })).toHaveClass('bg-success');
    expect(screen.getByText('1', { selector: '[tabindex]' })).not.toHaveClass('bg-success');
    expect(screen.getByText('10')).not.toHaveClass('bg-success');
    expect(screen.queryByText('3', { selector: '[tabindex]' })).not.toBeInTheDocument();
  });

  it('shows only the two counts when the ports cannot be read', async () => {
    ports = null;
    open('/ports');
    expect(await screen.findByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(screen.getByText(/2 of 4 ports active/)).toBeInTheDocument();
    expect(document.querySelector('.bg-success.h-8')).toBeNull();
  });

  it('says that a reboot was sent', async () => {
    const user = userEvent.setup();
    open();
    await user.click(await screen.findByRole('button', { name: 'Reboot' }));
    await user.click(await screen.findByRole('button', { name: 'Confirm' }));
    await waitFor(() => expect(notify.toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Reboot sent' })));
  });

  it('calls a refresh a refresh and lists no entry that is always off', async () => {
    const user = userEvent.setup();
    open();
    await user.click(await screen.findByRole('button', { name: 'More actions' }));
    const items = await screen.findAllByRole('menuitem');
    for (const item of items) expect(item).not.toHaveAttribute('data-disabled');
    expect(items.map((i) => i.textContent?.trim())).not.toContain('Re-probe (sync now)');
    await user.keyboard('{Escape}');
    expect(await screen.findByRole('button', { name: 'Refresh' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Sync' })).not.toBeInTheDocument();
  });

  it.each([['hypervisor', /^Hypervisor · /], ['unknown', /^Unknown type · /]])('names the type %s', async (type, text) => {
    device.device_type = type;
    open();
    expect(await screen.findByText(text)).toBeInTheDocument();
  });

  it('does not count clients the server did not count', async () => {
    open();
    // The reply for one device always holds client_count: 0.
    const label = await screen.findByText('Connected clients');
    expect(label.closest('div')!.parentElement).toHaveTextContent('Connected clients-');
  });
});

it('offers no change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  useAuthStore.setState({ user: makeUser({ role: 'viewer', is_org_admin: false, permissions: ['device:read'] }) });
  try {
    open();
    expect(await screen.findByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Reboot' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled();
    await user.click(screen.getByRole('button', { name: 'More actions' }));
    for (const item of await screen.findAllByRole('menuitem')) expect(item).toHaveAttribute('data-disabled');
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});
