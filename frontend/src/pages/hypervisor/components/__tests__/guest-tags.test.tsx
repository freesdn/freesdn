// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Proxmox takes a guest tag only in its pve-tag format, and FreeSDN passes tags through. Until 2026-12-08 the edit
 * configuration dialog staged "prod!" (it failed only when Proxmox ran it) and sent "web, db" as typed. It checks each
 * tag now and sends the list as Proxmox keeps it, ";"-separated.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosHeaders } from 'axios';
import { EditConfigDialog } from '../dialogs/EditConfigDialog';
import { hypervisorApi, type HypervisorVM } from '@/lib/api';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import { guestTagsOk, splitGuestTags } from '../helpers';

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));
vi.mock('@/lib/api', () => ({ hypervisorApi: { getVMConfig: vi.fn(), updateConfig: vi.fn(), getGuestAgentInfo: vi.fn() } }));
const ok = <T,>(data: T) => ({ data, status: 200, statusText: 'OK', headers: {}, config: { headers: new AxiosHeaders() } });
const vm = { id: null, vmid: 101, name: 'guest', node: 'pve1', vm_type: 'lxc', status: 'stopped', tags: [] } as unknown as HypervisorVM;

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(hypervisorApi.getVMConfig).mockResolvedValue(ok({ digest: 'a'.repeat(40), cores: 2, memory: 512, tags: 'web' }) as never);
  vi.mocked(hypervisorApi.updateConfig).mockResolvedValue(ok({ status: 'accepted' }) as never);
});

it('splits and checks tags the way Proxmox does', () => {
  expect(splitGuestTags(' web, db;prod  lab ')).toEqual(['web', 'db', 'prod', 'lab']);
  expect(['', 'web;db', 'a.b+c-d_e', '_x'].map(guestTagsOk)).toEqual([true, true, true, true]);
  expect(['prod!', '-web', '#lab', 'web;é'].map(guestTagsOk)).toEqual([false, false, false, false]);
});

it('refuses a tag Proxmox would refuse, and sends good ones ";"-separated', async () => {
  const user = userEvent.setup();
  renderWithProviders(<EditConfigDialog open onClose={() => {}} controllerId="c1" vm={vm} />, { queryClient: makeTestQueryClient() });
  const tags = await screen.findByRole('textbox', { name: 'Tags' });
  await user.clear(tags);
  await user.type(tags, 'web, prod!');
  await user.click(screen.getByRole('button', { name: /save/i }));
  expect(await screen.findByText('Each tag uses letters, digits, "_", "-", "+" or "."')).toBeInTheDocument();
  expect(hypervisorApi.updateConfig).not.toHaveBeenCalled();
  await user.clear(tags);
  await user.type(tags, 'web, db');
  await user.click(screen.getByRole('button', { name: /save/i }));
  await waitFor(() => expect(hypervisorApi.updateConfig).toHaveBeenCalledTimes(1));
  expect(vi.mocked(hypervisorApi.updateConfig).mock.calls[0][4]).toMatchObject({ tags: 'web;db' });
});
