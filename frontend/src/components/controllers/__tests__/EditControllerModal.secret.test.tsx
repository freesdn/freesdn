// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A controller moved to a new host, port or scheme needs its secret again in the same save: the backend never sends
 * a stored secret to a new address and answers 409 without it (S4). The edit form had no secret field, so any move
 * of a controller with a stored secret failed. It now asks for the right one (password, cloud client secret or
 * Proxmox token secret) when the address changes, and sends it only then.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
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
  }, 15_000);

  it('does not send a sync interval above a day, which the server refuses', async () => {
    const user = userEvent.setup();
    renderWithProviders(<EditControllerModal controller={base} open onOpenChange={() => {}} />);
    const interval = screen.getByRole('spinbutton', { name: /Sync interval/i });
    await user.clear(interval);
    await user.type(interval, '86401');
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(interval).toBeInvalid());
    expect(patches).toEqual([]);
    await user.clear(interval);
    await user.type(interval, '86400');
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(patches).toHaveLength(1));
    expect(patches[0]).toMatchObject({ sync_interval_seconds: 86400 });
  }, 15_000);

  it.each([
    ['tells it', { controller_min_seconds: 900, gateway_min_seconds: 1800 }, /shortest interval is 900 seconds \(15m\)\. A shorter one is raised/],
    ['does not (404)', null, /unless the server is set up differently/],
    ['answers something else', { items: [] }, /unless the server is set up differently/],
  ])('names the shortest sync interval when the server %s', async (_name, floors, text) => {
    const answer = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
    api.defaults.adapter = async (config) => {
      if (config.url !== '/system/sync-intervals') return answer(config);
      if (!floors) throw new AxiosError('Not found', 'ERR_BAD_REQUEST', config, null, { config, data: {}, status: 404, statusText: '', headers: {} } as AxiosResponse);
      return { config, data: floors, status: 200, statusText: '', headers: {} } as AxiosResponse;
    };
    renderWithProviders(<EditControllerModal controller={base} open onOpenChange={() => {}} />);
    expect(await screen.findByText(text)).toBeInTheDocument();
  });

  it.each([['Cancel', 1], ['Continue', 2]])('asks before it moves to a public address, answer %s', async (answer, requests) => {
    const params: unknown[] = [];
    const usual = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
    api.defaults.adapter = async (config) => {
      if (config.method !== 'patch') return usual(config);
      params.push(config.params);
      if (config.params?.confirm_public_host) return usual(config);
      const message = "Changing this controller's host to a PUBLIC address would send its stored credentials there. Resubmit with confirm_public_host=true to allow a public-internet controller.";
      throw new AxiosError('409', 'ERR_BAD_REQUEST', config, null, { config, data: { error: { code: 409, message } }, status: 409, statusText: '', headers: {} } as AxiosResponse);
    };
    const user = userEvent.setup();
    const close = vi.fn();
    renderWithProviders(<EditControllerModal controller={base} open onOpenChange={close} />);
    const host = screen.getByRole('textbox', { name: /Host/ });
    await user.clear(host);
    await user.type(host, '203.0.113.9');
    await user.type(await screen.findByLabelText('Password'), 'synthetic-pass');
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    const question = await screen.findByRole('alertdialog');
    expect(question).toHaveTextContent('would send its stored credentials there.');
    await user.click(within(question).getByRole('button', { name: answer }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    if (requests === 2) await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    else expect(close).not.toHaveBeenCalled();
    expect(params).toEqual([undefined, { confirm_public_host: true }].slice(0, requests));
    if (requests === 1) expect(screen.getByRole('textbox', { name: /Host/ })).toHaveValue('203.0.113.9');
  }, 15_000);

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
