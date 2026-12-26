// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A start, stop or restart of a service that was not confirmed (the server answers 502, "may have been made") says to
 * check the gateway, but the list under it stayed as it was before: only a success read it again.
 */
import { expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { AxiosError, AxiosHeaders, type InternalAxiosRequestConfig } from 'axios';
import GatewayDetailPage from '../GatewayDetailPage';
import { renderWithProviders } from '@/test-utils';

const ID = '12345678-1234-4123-8123-123456789abc';
const UNCLEAR = 'The gateway did not answer. The change may have been made; check the device.';
const api = vi.hoisted(() => ({ services: vi.fn(), control: vi.fn(), toast: vi.fn() }));

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: api.toast }) }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const empty = vi.fn().mockResolvedValue({ data: {} });
  const methods = {
    getById: vi.fn(async (id: string) => ({ data: {
      id, name: 'Edge one', vendor: 'opnsense', host: 'gateway.example.test', port: 443, is_online: true, settings: {},
      sync_enabled: true, sync_status: 'success', sync_interval_seconds: 300,
      created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z',
    } })),
    getServices: api.services,
    controlService: api.control,
  };
  return {
    ...actual,
    gatewayApi: new Proxy(methods, { get: (target, name) => (name in target ? target[name as keyof typeof target] : empty) }),
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});

it('reads the services again after a start that was not confirmed', async () => {
  const list = (running: number) => ({ data: { gateway_id: ID, vendor: 'opnsense', services: [{ id: 'unbound', name: 'unbound', description: 'Unbound DNS', running }] } });
  api.services.mockResolvedValueOnce(list(0)).mockResolvedValue(list(1));
  const config = { headers: new AxiosHeaders() } as InternalAxiosRequestConfig;
  api.control.mockRejectedValue(new AxiosError('Request failed with status code 502', AxiosError.ERR_BAD_RESPONSE, config, {}, {
    data: { error: { code: 502, message: UNCLEAR, type: 'outcome_unknown' } }, status: 502, statusText: '', headers: {}, config,
  }));
  renderWithProviders(<GatewayDetailPage />, { initialPath: `/firewall/gateways/${ID}/services`, routePath: '/firewall/gateways/:id/:tab' });
  fireEvent.click(await screen.findByRole('button', { name: /^Start/ }, { timeout: 8000 }));
  await waitFor(() => expect(api.toast).toHaveBeenCalledWith(expect.objectContaining({ description: UNCLEAR })));
  expect(await screen.findByRole('button', { name: /^Stop/ })).toBeInTheDocument();
}, 20_000);
