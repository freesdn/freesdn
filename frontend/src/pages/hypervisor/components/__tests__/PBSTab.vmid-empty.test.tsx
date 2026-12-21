// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * With a VMID filter set, an empty snapshot list names the VMID. Until 2026-12-08 it read "No backup snapshots found
 * in this storage." while the storage held other guests' backups.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { PBSTab } from '../PBSTab';

const api = vi.hoisted(() => ({ getStorage: vi.fn(), getPrunePreview: vi.fn(), stageBackupPrune: vi.fn() }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, hypervisorApi: api };
});

const CID = 'c0000001-0000-4000-8000-000000000001';

beforeEach(() => {
  localStorage.clear();
  api.getStorage.mockReset().mockResolvedValue({ data: [{ storage: 'pbs1', storage_type: 'pbs', content: 'backup' }] });
  api.getPrunePreview.mockReset().mockImplementation(async (_c, _n, _s, vmid?: number) => ({
    data: vmid ? [] : [{ volid: 'pbs1:backup/vm/100/2026-12-01', mark: 'keep' }],
  }));
});

it('names the VMID when the filter matches no snapshot', async () => {
  renderWithProviders(<PBSTab controllerId={CID} nodes={[{ node: 'pve1' } as never]} />);
  fireEvent.change(await screen.findByLabelText('VMID:'), { target: { value: '205' } });
  expect(await screen.findByText('No backup snapshots for VMID 205 in this storage.')).toBeInTheDocument();
  expect(screen.queryByText('No backup snapshots found in this storage.')).not.toBeInTheDocument();
});
