// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A deletion that cannot be reviewed said "unavailable, protected, locked, or controller changed" and, with several
 * guests, not which one. Each guest now shows its own reason.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { AxiosError, AxiosHeaders, type AxiosResponse } from 'axios';
import { hypervisorApi } from '@/lib/api';
import { useUIStore } from '@/stores';
import { renderWithProviders } from '@/test-utils';
import { DeleteGuestDialog } from '../DeleteGuestDialog';

vi.mock('@/lib/api', () => ({ hypervisorApi: { getVMConfig: vi.fn(), deleteVM: vi.fn(), bulkAction: vi.fn() } }));
const config = { headers: new AxiosHeaders() };
const DIGEST = 'a'.repeat(40);
const answers: Record<number, unknown> = {
  101: { digest: DIGEST, name: 'web' },
  102: { digest: DIGEST, name: 'db', protection: 1 },
  103: { digest: DIGEST, name: 'mail', lock: 'backup' },
  104: { name: 'no-digest' },
};

beforeEach(() => {
  vi.resetAllMocks();
  useUIStore.setState({ readOnlyMode: false });
  vi.mocked(hypervisorApi.getVMConfig).mockImplementation(async (_c, _node, _type, vmid) => {
    const response = (status: number, data: unknown) => ({ data, status, statusText: '', headers: {}, config }) as AxiosResponse;
    if (vmid === 105) throw new AxiosError('fail', 'ERR_BAD_RESPONSE', config, null, response(502, { error: { code: 502, message: 'pve2 did not answer' } }));
    return response(200, answers[vmid]) as never;
  });
});

it('names the guest that cannot be deleted, and why', async () => {
  renderWithProviders(<DeleteGuestDialog controllerId="c1" onClose={() => {}}
    targets={[101, 102, 103, 104, 105].map((vmid) => ({ node: 'pve1', vm_type: 'qemu', vmid }))} />);
  const box = (vmid: number) => screen.getByText(`VM ${vmid} · pve1`).parentElement!;
  await screen.findByText(/^Review unavailable/);
  expect(box(102)).toHaveTextContent('Protected in Proxmox. Turn the protection off there first.');
  expect(box(103)).toHaveTextContent('Locked by Proxmox (backup). Wait until that task has ended.');
  expect(box(104)).toHaveTextContent('Its configuration could not be verified.');
  expect(box(105)).toHaveTextContent('pve2 did not answer');
  expect(box(101)).not.toHaveTextContent(/Protected|Locked|verified|answer/);
  expect(screen.getByRole('button', { name: 'Submit deletion' })).toBeDisabled();
});
