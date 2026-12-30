// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * No Omada controller of the lab (5.15, 6.2, 6.3) offers top talkers or anomalies. The page said "Failed to load" with a
 * "Try again" that could never help. It gives the controller's answer now, and still tells a failure apart.
 */
import { fireEvent, screen } from '@testing-library/react';
import { beforeEach, expect, it, vi, type Mock } from 'vitest';

import { gatewayInsightsApi } from '@/lib/api/gatewayInsights';
import { renderWithProviders } from '@/test-utils';
import GatewayInsightsPage from '../GatewayInsightsPage';

vi.mock('@/lib/api/everyRow', () => ({ everyController: vi.fn().mockResolvedValue({ items: [{ id: 'c1', name: 'Omada' }] }), everySite: vi.fn().mockResolvedValue([]) }));
vi.mock('@/lib/api/gatewayInsights', () => ({ gatewayInsightsApi: { anomalies: vi.fn(), meshTopology: vi.fn() } }));

const SENTENCE = 'This version of the Omada controller does not offer this function';
const failed = (status: number, message: string) =>
  Object.assign(new Error('failed'), { isAxiosError: true, response: { status, data: { error: { code: status, message } } } });
const anomalies = gatewayInsightsApi.anomalies as unknown as Mock;
const mesh = gatewayInsightsApi.meshTopology as unknown as Mock;
const open = () => renderWithProviders(<GatewayInsightsPage />, { initialPath: '/gateway/insights?controller=c1&site=s1' });

beforeEach(() => {
  anomalies.mockReset().mockRejectedValue(failed(501, SENTENCE));
  mesh.mockReset().mockRejectedValue(failed(501, SENTENCE));
});

it('says that the controller does not offer anomalies and the mesh, without a retry', async () => {
  open();
  expect(await screen.findByText('FreeSDN cannot read this from this version of the Omada controller.')).toBeInTheDocument();
  expect(screen.queryByText('No anomalies')).toBeNull();
  expect(screen.queryByRole('button', { name: 'Try again' })).toBeNull();
  fireEvent.mouseDown(screen.getByRole('tab', { name: /Mesh/ }));
  await vi.waitFor(() => expect(mesh).toHaveBeenCalled());
  expect(await screen.findByText('FreeSDN cannot read this from this version of the Omada controller.')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Try again' })).toBeNull();
});

it('keeps the retry for a read that failed', async () => {
  anomalies.mockRejectedValue(failed(502, 'The controller did not answer'));
  open();
  expect(await screen.findByRole('button', { name: 'Try again' })).toBeInTheDocument();
});
