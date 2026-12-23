// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The backend keeps a device host as typed and builds `https://{host}:{port}` from it. Until 2026-12-08 the TrueNAS
 * and Proxmox add dialogs took any text as the host, so `https://nas.example.test` or `nas.example.test:443` was sent
 * and failed at the first connection with an error that did not say why. The host field now says what it takes.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { AddHypervisorDialog } from '@/pages/hypervisor/components/dialogs/AddHypervisorDialog';
import { AddTrueNASDialog } from '../AddTrueNASDialog';

// Whole pages and dialogs are filled in: more than the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const MESSAGE = 'Enter a host name or IP address only, without https:// or a port.';
const oldAdapter = api.defaults.adapter;
let posts: { url: string; host?: string }[] = [];

beforeEach(() => {
  posts = [];
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    if (config.method === 'post') posts.push({ url: config.url ?? '', host: JSON.parse(String(config.data ?? '{}')).host });
    const data = config.method === 'post' ? { success: true, message: 'ok' } : { items: [], total: 0 };
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('TrueNAS: a URL as the host is refused before the test is sent', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AddTrueNASDialog open onOpenChange={() => {}} />);
  await user.type(screen.getByPlaceholderText('truenas.lan or 100.x.y.z'), 'https://nas.example.test');
  await user.type(screen.getByLabelText('API key'), '3-abc');
  await user.click(screen.getByRole('button', { name: 'Test connection' }));
  expect(await screen.findByText(MESSAGE)).toBeInTheDocument();
  expect(posts).toEqual([]);

  await user.clear(screen.getByPlaceholderText('truenas.lan or 100.x.y.z'));
  await user.type(screen.getByPlaceholderText('truenas.lan or 100.x.y.z'), ' 2001:db8::20 ');
  await user.click(screen.getByRole('button', { name: 'Test connection' }));
  await waitFor(() => expect(posts).toHaveLength(1));
  expect(posts[0].host).toBe('2001:db8::20');
  expect(screen.queryByText(MESSAGE)).not.toBeInTheDocument();
});

it('Proxmox: a host with its port is refused before the test is sent', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AddHypervisorDialog open onOpenChange={() => {}} />);
  await user.type(screen.getByPlaceholderText('e.g. 192.168.1.100 or pve.local'), 'pve.example.test:8006');
  await user.type(screen.getByPlaceholderText('e.g. root@pam!freesdn'), 'root@pam!freesdn');
  await user.type(screen.getByLabelText(/API token secret/), '00000000-0000-4000-8000-000000000000');
  await user.click(screen.getByRole('button', { name: 'Test connection' }));
  expect((await screen.findAllByText(MESSAGE)).length).toBeGreaterThan(0);
  expect(posts).toEqual([]);
});
