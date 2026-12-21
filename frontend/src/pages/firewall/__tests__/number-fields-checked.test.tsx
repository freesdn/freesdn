// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Four whole-number fields on the priority pages read their text by hand until 2026-12-08. A camera access grant's
 * "expires in days" dropped 0, -1 or 400 without a word and created a grant that never expires; the gateway edit's
 * sync interval sent 10, -5 or nothing as typed (the gateway API takes 30 to 86400); a WireGuard peer's
 * keepalive turned 0 into empty; the NVR port reported a range error in English only. They use `IntegerInput` now.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { WireGuardPeerFormDialog } from '../GatewayResourceDialogs';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({ createWireGuardPeer: vi.fn(), getWireGuard: vi.fn() }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});
const GW = '12345678-1234-4123-8123-123456789abc';

beforeEach(() => {
  api.createWireGuardPeer.mockReset().mockResolvedValue({ data: {} });
  api.getWireGuard.mockReset().mockResolvedValue({ data: { servers: [{ uuid: 'u-1', name: 'wg-office' }], peers: [] } });
});

it('a WireGuard keepalive of 0 is sent as 0, and a negative one is refused', async () => {
  renderWithProviders(<WireGuardPeerFormDialog open onOpenChange={() => {}} gatewayId={GW} />);
  const inputs = screen.getAllByRole('textbox') as HTMLInputElement[];
  fireEvent.change(inputs[0], { target: { value: 'laptop' } });
  fireEvent.change(inputs[1], { target: { value: 'cHVibGljLWtleQ==' } });
  fireEvent.change(inputs[2], { target: { value: '10.10.10.2/32' } });
  const keepalive = screen.getByRole('spinbutton', { name: 'Keep-alive (sec)' });
  fireEvent.change(keepalive, { target: { value: '-5' } });
  expect(keepalive).toHaveAttribute('aria-invalid', 'true');
  fireEvent.change(keepalive, { target: { value: '0' } });
  expect(keepalive).not.toHaveAttribute('aria-invalid', 'true');
  await waitFor(() => expect(screen.getByRole('button', { name: 'Create' })).not.toBeDisabled());
  fireEvent.click(screen.getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(api.createWireGuardPeer).toHaveBeenCalledTimes(1));
  expect(api.createWireGuardPeer.mock.calls[0][1]).toMatchObject({ keepalive: 0 });
});

it('the access expiry, sync interval and NVR port take only a whole number in range', () => {
  const src = (p: string) => readFileSync(join(__dirname, '..', '..', '..', p), 'utf8');
  const access = src('components/cameras/CameraAccessPanel.tsx');
  expect(access).toMatch(/<IntegerInput aria-label=\{t\('CameraAccessPanel\.form\.expiresLabel'\)\}\s+min=\{1\}\s+max=\{365\}/);
  expect(access).not.toMatch(/parseInt\(expires/);
  expect(src('pages/firewall/FirewallPage.tsx')).toMatch(/<IntegerInput\s+id="edit_gw_interval"\s+min=\{30\}\s+max=\{86400\}/);
  expect(src('pages/cameras/NVRDetailPage.tsx')).toMatch(/<IntegerInput aria-label=\{t\('NVRDetailPage\.settings\.port'\)\} min=\{1\} max=\{65535\}/);
});
