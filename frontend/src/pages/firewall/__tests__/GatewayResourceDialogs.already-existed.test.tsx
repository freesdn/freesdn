// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A gateway create that met what the device already had succeeds with `data.already_existed` and changes nothing
 * (0481ce8e0: a MikroTik address list with the same entries, a VLAN that was there). The toast says so, not
 * "created".
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { DNSOverrideFormDialog } from '../GatewayResourceDialogs';
import { alreadyExisted } from '../alreadyExisted';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({ createDNSOverride: vi.fn() }));
const toast = vi.hoisted(() => vi.fn());
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));

const GW = '12345678-1234-4123-8123-123456789abc';

async function create() {
  renderWithProviders(<DNSOverrideFormDialog open onOpenChange={vi.fn()} gatewayId={GW} />);
  const boxes = screen.getAllByRole('textbox');
  fireEvent.change(boxes[0], { target: { value: 'nas' } });
  fireEvent.change(boxes[1], { target: { value: 'lab.invalid' } });
  fireEvent.change(boxes[2], { target: { value: '192.0.2.30' } });
  fireEvent.click(screen.getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(toast).toHaveBeenCalledTimes(1));
  return toast.mock.calls[0][0] as { description: string };
}

beforeEach(() => {
  api.createDNSOverride.mockReset();
  toast.mockReset();
});

describe('a create that was already there', () => {
  it('says nothing was changed', async () => {
    api.createDNSOverride.mockResolvedValue({ data: { success: true, message: 'OK', data: { already_existed: true } } });
    expect((await create()).description).toBe('It was already there; nothing was changed.');
  });

  it('still says created for a new one', async () => {
    api.createDNSOverride.mockResolvedValue({ data: { success: true, message: 'OK', data: { uuid: 'u1' } } });
    expect((await create()).description).not.toBe('It was already there; nothing was changed.');
  });

  it('reads only the flag, never a message', () => {
    expect(alreadyExisted({ data: { data: { already_existed: true } } })).toBe(true);
    expect(alreadyExisted({ data: { already_existed: true } })).toBe(true);
    expect(alreadyExisted({ data: { message: 'already exists', data: {} } })).toBe(false);
    expect(alreadyExisted({ data: { data: { already_existed: 'yes' } } })).toBe(false);
    expect(alreadyExisted(undefined)).toBe(false);
  });
});
