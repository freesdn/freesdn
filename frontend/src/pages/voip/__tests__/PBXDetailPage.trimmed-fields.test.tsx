// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Required text on the VoIP create forms counts only once it holds more than spaces, and is sent trimmed. Until
 * 2026-12-08 "   " enabled "Create" on the extension, DID, trunk, call and ring group dialogs, and " 205 " was staged
 * as the extension number with its spaces. Secrets are left exactly as typed.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { trimFormText } from '@/lib/utils';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PBXDetailPage from '../PBXDetailPage';

// Whole pages and dialogs are filled in: more than the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const PBX_ID = '5b6c7d8e-1111-4222-8333-444455556666';
const oldAdapter = api.defaults.adapter;
const staged: Array<{ url: string; body: Record<string, unknown> }> = [];

beforeEach(() => {
  staged.length = 0;
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    let data: unknown = {};
    if (config.method === 'post' && String(config.url).includes('/changes/')) {
      staged.push({ url: String(config.url), body: JSON.parse(String(config.data)) });
      data = { id: 'c1', status: 'pending' };
    } else if (config.url === `/voip/pbx/${PBX_ID}`) {
      data = { id: PBX_ID, name: 'Main PBX', pbx_type: 'freepbx', ip_address: '198.51.100.30', api_port: 443, sip_port: 5060, is_active: true };
    }
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

describe('trimFormText', () => {
  it('trims text but leaves secrets and other values alone', () => {
    expect(trimFormText({ name: '  Front desk ', secret: ' s3 ', voicemail_pin: ' 12 ', port: 5060, on: true }))
      .toEqual({ name: 'Front desk', secret: ' s3 ', voicemail_pin: ' 12 ', port: 5060, on: true });
  });
});

it('spaces alone do not enable Create, and the extension number is staged trimmed', async () => {
  const user = userEvent.setup();
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}/extensions`, routePath: '/voip/pbx/:id/:tab' });
  await user.click(await screen.findByRole('button', { name: /Create extension/ }));
  const dialog = await screen.findByRole('dialog');
  const create = within(dialog).getByRole('button', { name: /^Create/ });

  await user.type(within(dialog).getByLabelText('Extension number'), '   ');
  await user.type(within(dialog).getByLabelText('Display name'), '   ');
  expect(create).toBeDisabled();

  await user.type(within(dialog).getByLabelText('Extension number'), '205 ');
  await user.type(within(dialog).getByLabelText('Display name'), 'Front desk ');
  await user.click(create);
  await waitFor(() => expect(staged).toHaveLength(1));
  expect(staged[0].body).toMatchObject({ target_id: '205', payload: { name: 'Front desk' } });
});
