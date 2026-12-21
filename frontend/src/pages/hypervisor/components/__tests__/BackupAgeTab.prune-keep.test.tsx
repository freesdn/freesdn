// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The backup age tab's prune sends only keep values above 0 (0 is "not set", and Proxmox refuses it since cce63f946).
 * Until 2026-12-08 a 0 still enabled "Prune now", which then staged a prune with no keep values at all; and the
 * preview asked Proxmox without the typed values, so it showed the storage's own retention instead of what the prune
 * removes. Now the preview carries the same values the prune stages, and a 0 alone does not enable the prune.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils';
import { BackupAgeTab } from '../BackupAgeTab';

const api = vi.hoisted(() => ({
  getBackupAgeReport: vi.fn(), getStorage: vi.fn(), getPrunePreview: vi.fn(), stageBackupPrune: vi.fn(),
}));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, hypervisorApi: api };
});

const CID = 'c0000001-0000-4000-8000-000000000002';

beforeEach(() => {
  api.getBackupAgeReport.mockReset().mockResolvedValue({ data: [] });
  api.getStorage.mockReset().mockResolvedValue({ data: [{ storage: 'backup1', content: 'backup,iso' }] });
  api.getPrunePreview.mockReset().mockResolvedValue({ data: [{ volid: 'backup1:backup/vzdump-qemu-100.vma.zst', mark: 'remove' }] });
  api.stageBackupPrune.mockReset().mockResolvedValue({ data: { id: 'c1' } });
});

it('previews the typed keep values, and a 0 alone does not enable the prune', async () => {
  const user = userEvent.setup();
  renderWithProviders(<BackupAgeTab controllerId={CID} nodes={[{ node: 'pve1' } as never]} />);
  await user.click(await screen.findByText('Prune backups'));
  await user.click(screen.getByRole('combobox', { name: 'Storage (backup-capable)' }));
  await user.click(await screen.findByRole('option', { name: 'backup1' }));

  const keepLast = screen.getByLabelText('Keep last');
  const pruneNow = screen.getByRole('button', { name: /Prune now/ });
  await user.type(keepLast, '0');
  expect(pruneNow).toBeDisabled();

  await user.clear(keepLast);
  await user.type(keepLast, '2');
  expect(pruneNow).toBeEnabled();
  await user.click(screen.getByRole('button', { name: /Preview/ }));
  await waitFor(() => expect(api.getPrunePreview).toHaveBeenCalledTimes(1));
  expect(api.getPrunePreview).toHaveBeenCalledWith(CID, 'pve1', 'backup1', undefined, {
    keep_last: 2, keep_hourly: undefined, keep_daily: undefined, keep_weekly: undefined, keep_monthly: undefined, keep_yearly: undefined,
  });
});
