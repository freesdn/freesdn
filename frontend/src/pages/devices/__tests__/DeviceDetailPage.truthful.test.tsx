// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The device page shows each port as the server reports it (it coloured the first N ports, N being the active count),
 * answers a reboot, names the type, and offers nothing that is always off.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor, within } from '@testing-library/react';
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
const adopt = vi.fn<(method?: string) => [unknown, number]>();

beforeEach(() => {
  notify.toast.mockClear();
  adopt.mockReset();
  device = {
    id: 'd-1', name: 'sw-core', device_type: 'switch', model: 'S24', manufacturer: 'omada', mac_address: '00:11:22:33:44:55',
    ip_address: '10.0.0.2', firmware_version: '1.0', serial_number: null, status: 'online', is_active: true, is_managed: true,
    uptime_seconds: 60, cpu_usage_percent: null, memory_usage_percent: null, controller_id: 'c-1', credential_id: null,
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
    if (url.endsWith('/devices/d-1/adopt')) {
      const [data, status] = adopt(config.method);
      if (status === 200) return make(data);
      throw Object.assign(new Error(String(status)), { isAxiosError: true, config, response: make(data, status) });
    }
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
  it('has a heading for the page when the device could not be read', async () => {
    api.defaults.adapter = () => Promise.reject(new Error('boom'));
    open();
    expect(await screen.findByRole('heading', { level: 1, name: 'Failed to load device' })).toBeInTheDocument();
  });

  it('colours the ports that are up, by their own number', async () => {
    open('/ports');
    expect(await screen.findByText('9')).toHaveClass('bg-success');
    expect(screen.getByText('2', { selector: '[tabindex]' })).toHaveClass('bg-success');
    expect(screen.getByText('1', { selector: '[tabindex]' })).not.toHaveClass('bg-success');
    expect(screen.getByText('10')).not.toHaveClass('bg-success');
    expect(screen.queryByText('3', { selector: '[tabindex]' })).not.toBeInTheDocument();
  });

  it.each([['degraded', true], ['offline', false]])('offers a restart of a device that answers (%s)', async (status, offered) => {
    device.status = status;
    open();
    const button = await screen.findByRole('button', { name: 'Reboot' });
    expect((button as HTMLButtonElement).disabled).toBe(!offered);
  });

  it('offers no restart without a controller, which the server always refuses, and says why', async () => {
    device.controller_id = null;
    open();
    expect(await screen.findByRole('button', { name: 'Reboot' })).toBeDisabled();
    expect(screen.getByText('Only a device on a controller can be rebooted here')).toBeInTheDocument();
  });

  it('names each port with its state, and tells a disabled one from an inactive one', async () => {
    open('/ports');
    expect(await screen.findByRole('img', { name: 'Port 9 · Active' })).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Port 10 · Disabled' })).toHaveClass('border-dashed');
    expect(screen.getByRole('img', { name: 'Port 1 · Inactive' })).not.toHaveClass('border-dashed');
    expect(screen.getByText('Disabled')).toBeInTheDocument();
    expect(screen.queryByText('Unknown')).not.toBeInTheDocument();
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
    // It names the device and what its restart does, as the device list.
    const dialog = await screen.findByRole('alertdialog', { name: 'Reboot' });
    expect(dialog).toHaveTextContent('sw-core');
    expect(dialog).toHaveTextContent('It drops its clients and links until it is back up.');
    await user.click(within(dialog).getByRole('button', { name: 'Reboot' }));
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

  it('shows the 0 clients the server counted', async () => {
    open();
    const label = await screen.findByText('Connected clients');
    expect(label.closest('div')!.parentElement).toHaveTextContent('Connected clients0');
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

it('says why an operator cannot restart a firewall', async () => {
  const before = useAuthStore.getState().user;
  Object.assign(device, { external_id: 'gateway:c1', controller_id: 'c1', manufacturer: 'OPNsense' });
  useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['device:read', 'device:update', 'device:reboot'] }) });
  try {
    open();
    expect(await screen.findByText(/Restarting a firewall takes its site off the network/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Reboot' })).toBeDisabled();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});

describe('adoption', () => {
  const button = () => screen.queryByRole('button', { name: 'Adopt' });

  it.each([[false], [undefined]])('is not offered while the server says %s', async (value) => {
    device.can_be_adopted = value;
    device.status = 'unknown';
    open();
    expect(await screen.findByText('Connected clients')).toBeInTheDocument();
    expect(button()).not.toBeInTheDocument();
    expect(screen.queryByText('Not adopted')).not.toBeInTheDocument();
  });

  it('is sent once, says so, and is no longer offered after that', async () => {
    const user = userEvent.setup();
    Object.assign(device, { can_be_adopted: true, status: 'unknown', lifecycle_error: 'No rule adopts it: somebody had its controller forget it' });
    adopt.mockImplementation(() => {
      Object.assign(device, { can_be_adopted: false, status: 'adopting', lifecycle_error: null });
      return [{ success: true, message: 'x', device_id: 'd-1' }, 200];
    });
    open();
    expect(await screen.findByText('Not adopted')).toBeInTheDocument();
    expect(screen.getByText('No rule adopts it: somebody had its controller forget it')).toBeInTheDocument();
    await user.click(button()!);
    await waitFor(() => expect(button()).not.toBeInTheDocument());
    expect(adopt.mock.calls).toEqual([['post']]);
    expect(notify.toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Adoption sent' }));
    expect(screen.getByText('Adoption in progress')).toBeInTheDocument();
  });

  it("shows the server's reason for a refusal and reads the device again", async () => {
    const user = userEvent.setup();
    Object.assign(device, { can_be_adopted: true, status: 'adoption_failed' });
    adopt.mockImplementation(() => {
      Object.assign(device, { can_be_adopted: false, status: 'online' });
      return [{ detail: 'Device already adopted' }, 409];
    });
    open();
    // The status badge says it, too.
    expect((await screen.findAllByText('Adoption failed')).length).toBeGreaterThan(0);
    await user.click(button()!);
    await waitFor(() => expect(notify.toast).toHaveBeenCalledWith(expect.objectContaining({ description: 'Device already adopted', variant: 'destructive' })));
    await waitFor(() => expect(button()).not.toBeInTheDocument());
  });

  it('is off for an account the server would refuse', async () => {
    const before = useAuthStore.getState().user;
    Object.assign(device, { can_be_adopted: true, status: 'unknown' });
    useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['device:read', 'device:update', 'device:reboot'] }) });
    try {
      open();
      expect(await screen.findByText('Not adopted')).toBeInTheDocument();
      expect(button()).toBeDisabled();
      expect(screen.getByText('Needs an administrator')).toBeInTheDocument();
    } finally {
      act(() => useAuthStore.setState({ user: before }));
    }
  });
});
