// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A controller moved to a new host, port or scheme needs its secret again in the same save: the backend never sends
 * a stored secret to a new address and answers 409 without it (S4). The edit form had no secret field, so any move
 * of a controller with a stored secret failed. It now asks for the right one (password, cloud client secret or
 * Proxmox token secret) when the address changes, and sends it only then.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { controllerSecretKey, EditControllerModal } from '../EditControllerModal';

const oldAdapter = api.defaults.adapter;
const patches: Record<string, unknown>[] = [];

const base = {
  id: '55555555-5555-4555-8555-555555555555',
  name: 'HQ controller',
  description: null,
  controller_type: 'omada',
  host: '198.51.100.10',
  port: 8043,
  use_ssl: true,
  verify_ssl: false,
  sync_enabled: true,
  sync_interval_seconds: 300,
  is_active: true,
  site_id: '22222222-2222-4222-8222-222222222222',
  config: { username: 'admin', password: '***REDACTED***' },
};

beforeEach(() => {
  patches.length = 0;
  api.defaults.adapter = async (config) => {
    if (config.method === 'patch') patches.push(JSON.parse(String(config.data)));
    return { config, data: config.method === 'patch' ? base : { items: [] }, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

describe('controllerSecretKey', () => {
  it('follows the backend choice', () => {
    expect(controllerSecretKey(base)).toBe('password');
    expect(controllerSecretKey({ ...base, connection_mode: 'cloud' })).toBe('client_secret');
    expect(controllerSecretKey({ ...base, controller_type: 'proxmox', config: { token_id: 'u@pam!t', token_secret: '***REDACTED***' } })).toBe('token_secret');
    expect(controllerSecretKey({ ...base, controller_type: 'proxmox', config: { password: '***REDACTED***' } })).toBe('password');
  });
});

describe('EditControllerModal', () => {
  it('asks for the password when the host changes, and sends it with the move', async () => {
    const user = userEvent.setup();
    renderWithProviders(<EditControllerModal controller={base} open onOpenChange={() => {}} />);
    expect(screen.queryByLabelText('Password')).toBeNull();
    const host = screen.getByRole('textbox', { name: /Host/ });
    await user.clear(host);
    await user.type(host, '198.51.100.11');
    const secret = await screen.findByLabelText('Password');
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    expect(await screen.findByText('Enter the secret to save the new address')).toBeInTheDocument();
    expect(patches).toEqual([]);
    await user.type(secret, 'synthetic-pass');
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(patches).toHaveLength(1));
    expect(patches[0]).toMatchObject({ host: '198.51.100.11', password: 'synthetic-pass' });
  });

  it('saves a change that keeps the address without a secret', async () => {
    const user = userEvent.setup();
    renderWithProviders(<EditControllerModal controller={base} open onOpenChange={() => {}} />);
    const name = screen.getByRole('textbox', { name: /Controller name/ });
    await user.clear(name);
    await user.type(name, 'HQ');
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(patches).toHaveLength(1));
    expect(patches[0]).not.toHaveProperty('password');
  });
});
