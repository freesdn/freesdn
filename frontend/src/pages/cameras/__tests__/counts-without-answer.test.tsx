// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until 2026-12-08 the NVR page's channel counts (header and Channels tab) read 0 while the channel list was on its
 * way or after its read failed, and a Proxmox node's VM and container counts read 0/0 while the guest lists were.
 * A count with no answer reads "-" now, as on the Firewall and NVR list pages.
 */
import type { AxiosResponse } from 'axios';
import { AxiosError } from 'axios';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { cleanup, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import NVRDetailPage from '../NVRDetailPage';

const NVR_ID = '3c4d5e6f-1111-4222-8333-444455556666';
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  useAuthStore.setState({
    user: { id: 'u', username: 'u', organization_id: 'o', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    const reply = (status: number, data: unknown) => ({ config, data, status, statusText: String(status), headers: {} } as AxiosResponse);
    if (config.url === `/cameras/nvrs/${NVR_ID}/channels`) {
      throw new AxiosError('fail', 'ERR_BAD_RESPONSE', config, null, reply(502, { error: { code: 502, message: 'NVR unreachable' } }));
    }
    if (config.url === `/cameras/nvrs/${NVR_ID}`) return reply(200, { id: NVR_ID, name: 'Main NVR', status: 'offline', vendor: 'hikvision', ip_address: '198.51.100.40' });
    return reply(200, {});
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('the NVR channel counts read "-" when the channel list could not be read', async () => {
  renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${NVR_ID}/overview`, routePath: '/cameras/nvrs/:id/:tab' });
  const card = (await screen.findAllByText('Online')).map((el) => el.closest('[class*="card"], [data-slot="card"]') ?? el.parentElement!)[0] as HTMLElement;
  expect(await within(card).findByText('-')).toBeInTheDocument();
  expect(within(card).queryByText('0')).not.toBeInTheDocument();
  const tab = screen.getByRole('tab', { name: /Channels/ });
  expect(tab.textContent).not.toMatch(/\d/);
});

it('a Proxmox node shows "-" for guest counts without an answer', () => {
  const src = readFileSync(join(__dirname, '..', '..', 'hypervisor', 'HypervisorPage.tsx'), 'utf8');
  expect(src).toContain("const qemuRatio = vmsUnknown ? '-' : `${runningQemu}/${nodeQemu.length}`;");
  expect(src).toContain('vmsUnknown={vmsLoading || !!vmsError}');
  expect(src).toContain('ctsUnknown={ctsLoading || !!ctsError}');
  expect(src).toContain('count: vmsUnknown ? undefined : nodeQemu.length');
});
