// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The note over a gateway's tabs. It covered thirteen reads of one of the page's three layouts: MikroTik and OpenWrt
 * had none, a card whose read failed (IPsec status, IDS status, the monitoring figures) was left out without a word,
 * and a table whose refresh failed went on showing its old rows as if they were current.
 */
import { expect, it, vi } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useQuery } from '@tanstack/react-query';
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';

import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import { GatewayReadProblems } from '../GatewayLiveReadNotice';

const GW = 'gw-1';
const NOTE = 'Some data failed to load. Results may be incomplete.';
const failure = (status: number) => new AxiosError('x', 'ERR', {} as InternalAxiosRequestConfig, {}, {
  data: { error: { code: status, message: 'x' } }, status, statusText: '', headers: {}, config: {},
} as AxiosResponse);

function Tab({ read, fn, enabled = true }: { read: string; fn: () => Promise<unknown>; enabled?: boolean }) {
  useQuery({ queryKey: ['gateways', GW, read], queryFn: fn, enabled, retry: false });
  return <GatewayReadProblems gatewayId={GW} />;
}

it.each(['ipsec-status', 'ids-status', 'temperature', 'firewall-rules'])('says so when %s could not be read, and asks again', async (read) => {
  const fn = vi.fn().mockRejectedValue(failure(502));
  renderWithProviders(<Tab read={read} fn={fn} />);
  await screen.findByText(NOTE);
  fn.mockResolvedValue({ data: {} });
  await userEvent.click(screen.getByRole('button', { name: /retry/i }));
  await waitFor(() => expect(screen.queryByText(NOTE)).not.toBeInTheDocument());
  expect(fn).toHaveBeenCalledTimes(2);
});

it('says so when a refresh failed and the old rows stay', async () => {
  const queryClient = makeTestQueryClient();
  const fn = vi.fn().mockResolvedValueOnce({ data: { arp_entries: [{}] } }).mockRejectedValue(failure(504));
  renderWithProviders(<Tab read="arp" fn={fn} />, { queryClient });
  await waitFor(() => expect(queryClient.getQueryData(['gateways', GW, 'arp'])).toBeTruthy());
  expect(screen.queryByText(NOTE)).not.toBeInTheDocument();
  await act(async () => { await queryClient.refetchQueries(); });
  await screen.findByText(NOTE);
});

it('is quiet about what the gateway cannot answer, and about a table that says it itself', async () => {
  const queryClient = makeTestQueryClient();
  const { rerender } = renderWithProviders(<Tab read="temperature" fn={() => Promise.reject(failure(501))} />, { queryClient });
  await waitFor(() => expect(queryClient.getQueryState(['gateways', GW, 'temperature'])?.status).toBe('error'));
  expect(screen.queryByText(NOTE)).not.toBeInTheDocument();
  rerender(<Tab read="port-forwards" fn={() => Promise.reject(failure(502))} />);
  await waitFor(() => expect(queryClient.getQueryState(['gateways', GW, 'port-forwards'])?.status).toBe('error'));
  expect(screen.queryByText(NOTE)).not.toBeInTheDocument();
});

it('goes when another tab is opened', async () => {
  const fn = () => Promise.reject(failure(502));
  const { rerender } = renderWithProviders(<Tab read="status" fn={fn} />);
  await screen.findByText(NOTE);
  rerender(<Tab read="status" fn={fn} enabled={false} />);
  await waitFor(() => expect(screen.queryByText(NOTE)).not.toBeInTheDocument());
});
