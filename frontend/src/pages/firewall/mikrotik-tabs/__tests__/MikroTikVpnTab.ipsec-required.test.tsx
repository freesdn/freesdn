// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * RouterOS's L2TP `use-ipsec` is no, yes or required. Until 2026-12-08 the tab read it as a yes/no flag: a server set
 * to "required" showed IPsec as disabled on the card, opened its dialog with IPsec unticked, and any save from the
 * dialog (say, a new default profile) staged `use-ipsec: "no"`, switching IPsec off. The dialog now offers the three
 * values and keeps the router's.
 */
import { beforeEach, expect, it, vi, type Mock } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { MikroTikVpnTab } from '../MikroTikVpnTab';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    mikrotikApi: {
      getL2TPServer: vi.fn(),
      getPPTPServer: vi.fn(() => Promise.resolve({ data: { controller_id: 'c1', item: undefined, fetched_at: '' } })),
      updateL2TPServer: vi.fn(() => Promise.resolve({ data: {} })),
      updatePPTPServer: vi.fn(),
    },
  };
});

beforeEach(() => {
  vi.clearAllMocks();
  (mikrotikApi.getL2TPServer as unknown as Mock).mockResolvedValue({
    data: {
      controller_id: 'c1',
      fetched_at: '',
      item: { enabled: 'true', 'default-profile': 'default-encryption', authentication: 'mschap2', 'use-ipsec': 'required' },
    },
  });
});

it('keeps IPsec required when the L2TP server is saved', async () => {
  renderWithProviders(<MikroTikVpnTab controllerId="c1" isActive={true} />);
  expect(await screen.findByText('Required')).toBeTruthy();
  fireEvent.click((await screen.findAllByRole('button', { name: /Edit settings/i }))[0]);
  const mode = (await screen.findByLabelText('Use IPsec')) as HTMLSelectElement;
  expect(mode.value).toBe('required');
  fireEvent.change(screen.getByLabelText('Default profile'), { target: { value: 'l2tp-clients' } });
  fireEvent.click(screen.getByRole('button', { name: /Stage update/i }));
  await waitFor(() => expect(mikrotikApi.updateL2TPServer).toHaveBeenCalled());
  // Only what was changed is sent: a RouterOS edit leaves what the body does not name, so IPsec stays required.
  expect((mikrotikApi.updateL2TPServer as unknown as Mock).mock.calls[0][1]).toEqual({ 'default-profile': 'l2tp-clients' });
});
