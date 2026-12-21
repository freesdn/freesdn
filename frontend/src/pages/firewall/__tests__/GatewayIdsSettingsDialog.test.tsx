// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The IDS settings dialog offers OPNsense's own pattern matchers.
 *
 * The matcher was free text prefilled with Suricata's "aho-corasick", which
 * OPNsense's IDS model (`MPMAlgo`: ac, ac-ks, hs or blank) does not take. The
 * interfaces round-trip as the keys the reader now returns (`wan`, not `WAN`).
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { IDSSettingsFormDialog } from '../GatewayResourceDialogs';
import { idsMatcher } from '../gatewayWriteFields';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({ updateIDSSettings: vi.fn() }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});

const GW = '12345678-1234-4123-8123-123456789abc';
const close = vi.fn();
const CURRENT = { enabled: true, ips_mode: true, interfaces: ['wan', 'opt2'], pattern_matcher: 'hs' };

beforeEach(() => {
  api.updateIDSSettings.mockReset().mockResolvedValue({ data: {} });
  close.mockReset();
});

async function sent() {
  fireEvent.click(screen.getByRole('button', { name: 'Update' }));
  await waitFor(() => expect(api.updateIDSSettings).toHaveBeenCalledTimes(1));
  return api.updateIDSSettings.mock.calls[0];
}

it('sends back what the firewall has when nothing is changed', async () => {
  renderWithProviders(<IDSSettingsFormDialog open onOpenChange={close} gatewayId={GW} currentSettings={CURRENT} />);
  const [gw, body] = await sent();
  expect(gw).toBe(GW);
  expect(body).toEqual({
    enabled: true,
    ips_mode: true,
    settings: { pattern_matcher: 'hs' },
    interfaces: ['wan', 'opt2'],
  });
});

it('picks a matcher from the ones OPNsense knows', async () => {
  const user = userEvent.setup();
  renderWithProviders(<IDSSettingsFormDialog open onOpenChange={close} gatewayId={GW} currentSettings={CURRENT} />);
  await user.click(screen.getByRole('combobox', { name: 'Pattern matcher' }));
  expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual([
    'Default',
    'Aho-Corasick',
    'Aho-Corasick, Ken Steele variant',
    'Hyperscan',
  ]);
  await user.click(screen.getByRole('option', { name: 'Default' }));
  const [, body] = await sent();
  expect(body.settings).toEqual({ pattern_matcher: 'default' });
});

it('reads older matcher names', () => {
  expect(['aho-corasick', 'Hyperscan', 'ac-ks', '', null, 'bogus'].map(idsMatcher)).toEqual([
    'ac',
    'hs',
    'ac-ks',
    'default',
    'default',
    'default',
  ]);
});

it('does not write its defaults when the gateway settings were never read', async () => {
  renderWithProviders(<IDSSettingsFormDialog open onOpenChange={close} gatewayId={GW} currentSettings={{}} />);
  const update = screen.getByRole('button', { name: 'Update' });
  expect(update).toBeDisabled();
  fireEvent.submit(update.closest('form')!);
  await new Promise((r) => setTimeout(r, 20));
  expect(api.updateIDSSettings).not.toHaveBeenCalled();
});
