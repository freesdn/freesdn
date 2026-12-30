// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The SNMP settings dialog edits what the router has. Until 2026-12-08 it opened blank and sent only non-empty
 * fields: a save switched SNMP off unless "Enable" was ticked again, and an emptied contact or location was left out,
 * so the router kept it while the dialog said saved (the main agent's lab recording on RouterOS 7.25). It now reads
 * /snmp when it opens, fills the form from it, and sends an emptied contact or location as "" (which clears it).
 */
import { beforeEach, expect, it, vi, type Mock } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { MikroTikSnmpTab } from '../MikroTikSnmpTab';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    mikrotikApi: {
      getSnmpSettings: vi.fn(),
      getSnmpTrapTargets: vi.fn(() => Promise.resolve({ data: [] })),
      getSnmpV3Users: vi.fn(() => Promise.resolve({ data: [] })),
      addSnmpTrapTarget: vi.fn(),
      removeSnmpTrapTarget: vi.fn(),
      addSnmpV3User: vi.fn(),
      updateSnmpV3User: vi.fn(),
      deleteSnmpV3User: vi.fn(),
      updateSnmpSettings: vi.fn(() => Promise.resolve({ data: {} })),
    },
  };
});

beforeEach(() => {
  vi.clearAllMocks();
  (mikrotikApi.getSnmpSettings as unknown as Mock).mockResolvedValue({
    data: {
      controller_id: 'c1',
      fetched_at: '',
      item: { enabled: 'true', contact: 'noc@example.com', location: 'DC rack 4', 'trap-community': '***' },
    },
  });
});

async function openDialog() {
  renderWithProviders(<MikroTikSnmpTab controllerId="c1" isActive={true} />);
  fireEvent.click(await screen.findByRole('button', { name: /^Edit settings/ }));
  return (await screen.findByLabelText('Contact')) as HTMLInputElement;
}

it('opens with what the router has', async () => {
  const contact = await openDialog();
  await waitFor(() => expect(contact.value).toBe('noc@example.com'));
  expect((screen.getByLabelText('Location') as HTMLInputElement).value).toBe('DC rack 4');
  // The server masks the community: the box said "***" as if that were its value.
  const community = screen.getByLabelText('Trap community') as HTMLInputElement;
  expect(community.value).toBe('');
  expect(community.placeholder).toBe('(leave empty to keep existing)');
  expect(screen.getByRole('checkbox')).toHaveAttribute('data-state', 'checked');
});

it('sends an emptied contact as empty and leaves SNMP on', async () => {
  const contact = await openDialog();
  await waitFor(() => expect(contact.value).toBe('noc@example.com'));
  fireEvent.change(contact, { target: { value: '' } });
  fireEvent.click(screen.getByRole('button', { name: 'Stage update' }));
  await waitFor(() => expect(mikrotikApi.updateSnmpSettings).toHaveBeenCalledWith('c1', { enabled: 'yes', contact: '' }));
});

it('cannot save before the current settings are read', async () => {
  (mikrotikApi.getSnmpSettings as unknown as Mock).mockReturnValue(new Promise(() => {}));
  renderWithProviders(<MikroTikSnmpTab controllerId="c1" isActive={true} />);
  fireEvent.click(await screen.findByRole('button', { name: /^Edit settings/ }));
  expect(await screen.findByRole('button', { name: 'Stage update' })).toBeDisabled();
});
