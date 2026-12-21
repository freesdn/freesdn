// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A read the router refused or never answered shows its error with "Try again" on the OpenWrt page, instead of an
 * empty list and a count of 0. Until 2026-12-08 a failed interface, firewall, port-forward, lease or ARP read read
 * as "No interfaces." and "0 interfaces".
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { OpenWrtTab } from '../OpenWrtTab';

const api = vi.hoisted(() => ({ interfaces: vi.fn() }));

vi.mock('@/lib/api/openwrt', () => {
  const methods: Record<string, unknown> = {
    getDeviceInfo: vi.fn(async () => ({ data: { info: { hostname: 'edge.example.test' } } })),
    listInterfaces: api.interfaces,
  };
  return {
    openwrtApi: new Proxy(methods, {
      get: (target, name) => (name in target ? target[name as string] : vi.fn(async () => ({ data: { items: [] } }))),
    }),
  };
});

const refused = () =>
  Object.assign(new Error('Request failed'), {
    isAxiosError: true,
    response: { status: 502, data: { detail: 'The router refused the read: Access denied' } },
  });

beforeEach(() => {
  api.interfaces.mockReset();
});

it('shows a failed interface read as failed, with the reason and a retry, not as no interfaces', async () => {
  api.interfaces.mockRejectedValue(refused());
  renderWithProviders(<OpenWrtTab controllerId="5d0c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69" />);
  expect(await screen.findByText('The router refused the read: Access denied')).toBeInTheDocument();
  expect(screen.queryByText('No interfaces.')).not.toBeInTheDocument();
  expect(screen.queryByText(/\d+ interfaces?$/)).not.toBeInTheDocument();

  api.interfaces.mockResolvedValue({ data: { items: [{ name: 'lan', device: 'br-lan', up: true }] } });
  fireEvent.click(screen.getByRole('button', { name: /Try again/ }));
  await waitFor(() => expect(screen.getByText('1 interface')).toBeInTheDocument());
});
