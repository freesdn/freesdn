// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The PBS tab's prune stages the keep values typed in its dialog, but the only preview asked Proxmox without them:
 * it showed the storage's own retention, and where none is set it failed, which left "Prune backups" disabled for
 * good. Since cce63f946 the preview takes the same keep values; the dialog previews exactly what the prune removes
 * and stages it only when that removes something (2026-12-08).
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils';
import { PBSTab } from '../PBSTab';

const api = vi.hoisted(() => ({ getStorage: vi.fn(), getPrunePreview: vi.fn(), stageBackupPrune: vi.fn() }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, hypervisorApi: api };
});

const CID = 'c0000001-0000-4000-8000-000000000001';
const backups = (remove: number) =>
  Array.from({ length: 5 }, (_, i) => ({ volid: `pbs1:backup/vm/100/2026-12-0${i + 1}`, mark: i < remove ? 'remove' : 'keep' }));

beforeEach(() => {
  api.getStorage.mockReset().mockResolvedValue({ data: [{ storage: 'pbs1', storage_type: 'pbs', content: 'backup' }] });
  api.stageBackupPrune.mockReset().mockResolvedValue({ data: { id: 'c1' } });
  // A storage with no retention set: Proxmox refuses a preview without keep values.
  api.getPrunePreview.mockReset().mockImplementation(async (_c, _n, _s, _v, keep?: Record<string, number | undefined>) => {
    const given = Object.values(keep ?? {}).filter((v) => v !== undefined);
    if (given.length === 0) throw Object.assign(new Error('no retention'), { isAxiosError: true, response: { status: 400, data: { detail: 'No prune options configured' } } });
    return { data: backups(keep?.keep_last === 1 ? 4 : 2) };
  });
});

it('previews the typed keep values in the dialog and stages the same ones', async () => {
  const user = userEvent.setup();
  renderWithProviders(<PBSTab controllerId={CID} nodes={[{ node: 'pve1' } as never]} />);
  const open = await screen.findByRole('button', { name: /Prune backups/ });
  await waitFor(() => expect(open).toBeEnabled());
  await user.click(open);
  const dialog = await screen.findByRole('dialog');

  const status = within(dialog).getByTestId('prune-dialog-preview');
  await waitFor(() => expect(status).toHaveTextContent('With these values, 2 of 5 backups are removed.'));
  expect(api.getPrunePreview).toHaveBeenLastCalledWith(CID, 'pve1', 'pbs1', undefined, { keep_last: 3, keep_daily: 7, keep_weekly: 4, keep_monthly: 3 });

  const keepLast = within(dialog).getByLabelText('Keep last');
  await user.clear(keepLast);
  await user.type(keepLast, '1');
  await waitFor(() => expect(status).toHaveTextContent('With these values, 4 of 5 backups are removed.'));

  await user.click(within(dialog).getByRole('button', { name: /Prune now/ }));
  await waitFor(() => expect(api.stageBackupPrune).toHaveBeenCalledTimes(1));
  expect(api.stageBackupPrune).toHaveBeenCalledWith(CID, {
    node: 'pve1', storage: 'pbs1', keep_last: 1, keep_daily: 7, keep_weekly: 4, keep_monthly: 3, vmid: undefined,
  });
});
