// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The address checks ignore surrounding spaces, so until 2026-12-08 " 192.0.2.40 " passed them and was written to the
 * gateway with its spaces, and a required field of spaces alone enabled "Create". The DNS, DHCP, port-forward and
 * shaper dialogs now need more than spaces and send their text trimmed (secrets stay exactly as typed).
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { DHCPStaticMappingFormDialog, DNSOverrideFormDialog } from '../GatewayResourceDialogs';
import { isBlank, trimFormText } from '@/lib/utils';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({ createDNSOverride: vi.fn(), createDHCPStaticMapping: vi.fn() }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});

const GW = '12345678-1234-4123-8123-123456789abc';
beforeEach(() => Object.values(api).forEach((fn) => fn.mockReset().mockResolvedValue({ data: {} })));

function fill(values: Record<number, string>) {
  const boxes = screen.getAllByRole('textbox');
  Object.entries(values).forEach(([i, value]) => fireEvent.change(boxes[Number(i)], { target: { value } }));
}

describe('trimFormText and isBlank', () => {
  it('keeps keys whose words name a secret, trims the rest', () => {
    expect(trimFormText({ mac_mapping: ' a ', public_key: ' k ', vmPassword: ' p ', voicemail_pin: ' 1 ', host: ' h ' }))
      .toEqual({ mac_mapping: 'a', public_key: ' k ', vmPassword: ' p ', voicemail_pin: ' 1 ', host: 'h' });
    expect([isBlank('  '), isBlank(undefined), isBlank(0), isBlank(' x ')]).toEqual([true, true, false, false]);
  });
});

it('a static lease of spaces cannot be created, and a padded one is sent trimmed', async () => {
  renderWithProviders(<DHCPStaticMappingFormDialog open onOpenChange={vi.fn()} gatewayId={GW} />);
  const create = screen.getByRole('button', { name: 'Create' });
  fill({ 0: '   ', 1: '   ' });
  expect(create).toBeDisabled();
  fill({ 0: ' 02:00:00:00:00:01 ', 1: ' 192.0.2.40 ' });
  fireEvent.click(create);
  await waitFor(() => expect(api.createDHCPStaticMapping).toHaveBeenCalledTimes(1));
  expect(api.createDHCPStaticMapping.mock.calls[0][1]).toMatchObject({ mac_address: '02:00:00:00:00:01', ip_address: '192.0.2.40' });
});

it('a DNS host override is sent trimmed', async () => {
  renderWithProviders(<DNSOverrideFormDialog open onOpenChange={vi.fn()} gatewayId={GW} />);
  fill({ 0: ' nas ', 1: ' lab.invalid', 2: '192.0.2.30 ' });
  fireEvent.click(screen.getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(api.createDNSOverride).toHaveBeenCalledTimes(1));
  expect(api.createDNSOverride.mock.calls[0][1]).toMatchObject({ hostname: 'nas', domain: 'lab.invalid', server: '192.0.2.30' });
});
