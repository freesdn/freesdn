// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A gateway read the adapter has no method for answers 501 (13ae890a). The tab says "Not supported on this
 * gateway" (no retry, asking again cannot change it) instead of an empty table or "unavailable, retry".
 */
import { describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import axios, { AxiosError, AxiosHeaders, type AxiosAdapter } from 'axios';

import { GatewayLiveReadNotice } from '../GatewayLiveReadNotice';
import { useGatewayNotSupported } from '../useGatewayNotSupported';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';

const GW = 'gw-1';

function failWith(status: number): Promise<never> {
  const adapter: AxiosAdapter = async (config) => {
    throw new AxiosError(`Request failed with status code ${status}`, AxiosError.ERR_BAD_RESPONSE, config, {}, {
      data: { error: { code: status, type: 'capability_not_supported', message: 'This gateway does not support this read' } },
      status,
      statusText: '',
      headers: new AxiosHeaders({ 'content-type': 'application/json' }),
      config,
      request: {},
    });
  };
  return axios.create({ adapter }).get(`/api/v1/firewall/gateways/${GW}/x`);
}

async function clientWithFailures(failures: Record<string, number>) {
  const queryClient = makeTestQueryClient();
  for (const [read, status] of Object.entries(failures)) {
    await queryClient.fetchQuery({ queryKey: ['gateways', GW, read], queryFn: () => failWith(status), retry: false }).catch(() => undefined);
  }
  return queryClient;
}

const route = { initialPath: `/firewall/gateways/${GW}`, routePath: '/firewall/gateways/:id' };

function Probe({ reads }: { reads: string[] }) {
  const notSupported = useGatewayNotSupported();
  return <div data-testid="probe">{notSupported(...reads) ?? 'table'}</div>;
}

describe('gateway reads that answer 501', () => {
  it('the live-read notice says not supported, with no retry', async () => {
    const queryClient = await clientWithFailures({ monit: 501 });
    renderWithProviders(<GatewayLiveReadNotice read="monit" onRetry={() => undefined} />, { ...route, queryClient });
    expect(screen.getByRole('status').textContent).toMatch(/not ?supported/i);
    expect(screen.queryByRole('button')).toBeNull();
  });

  it('an ordinary failure still offers a retry', async () => {
    const queryClient = await clientWithFailures({ monit: 502 });
    renderWithProviders(<GatewayLiveReadNotice read="monit" onRetry={() => undefined} />, { ...route, queryClient });
    expect(screen.queryByRole('status')).toBeNull();
    expect(screen.getByRole('button')).toBeTruthy();
  });

  it('a table says not supported only when every read behind it answered 501', async () => {
    const queryClient = await clientWithFailures({ 'virtual-ips': 501, vips: 502, 'routing-table': 501 });
    const { unmount } = renderWithProviders(<Probe reads={['virtual-ips', 'vips']} />, { ...route, queryClient });
    expect(screen.getByTestId('probe').textContent).toBe('table');
    unmount();
    renderWithProviders(<Probe reads={['routing-table']} />, { ...route, queryClient });
    expect(screen.getByTestId('probe').textContent).toMatch(/not ?supported/i);
  });

  it('reads of another gateway do not count', async () => {
    const queryClient = await clientWithFailures({ arp: 501 });
    renderWithProviders(<Probe reads={['arp']} />, { initialPath: '/firewall/gateways/gw-2', routePath: '/firewall/gateways/:id', queryClient });
    expect(screen.getByTestId('probe').textContent).toBe('table');
  });
});
