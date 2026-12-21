// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Number fields whose limits did not match what the server takes, until 2026-12-08: a prune keep count read with
 * parseInt sent "2.5" as 2 and 400 to a server that takes 1 to 365; a new guest took any number of cores (Proxmox
 * via FreeSDN takes 1 to 512 for a VM, 1 to 128 for a container); a camera intrusion rule's time threshold had no
 * upper limit (the server takes 0 to 10 seconds).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils';
import { keepCount, keepFieldBad } from '@/lib/pruneKeep';
import { BackupAgeTab } from '../BackupAgeTab';

const api = vi.hoisted(() => ({
  getBackupAgeReport: vi.fn(), getStorage: vi.fn(), getPrunePreview: vi.fn(), stageBackupPrune: vi.fn(),
}));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, hypervisorApi: api };
});

beforeEach(() => {
  api.getBackupAgeReport.mockReset().mockResolvedValue({ data: [] });
  api.getStorage.mockReset().mockResolvedValue({ data: [{ storage: 'backup1', content: 'backup,iso' }] });
  api.getPrunePreview.mockReset().mockResolvedValue({ data: [] });
  api.stageBackupPrune.mockReset().mockResolvedValue({ data: { id: 'c1' } });
});

it('a keep count is a whole number from 1 to 365; anything else blocks the prune and says why', async () => {
  expect([keepCount('2'), keepCount(' 365 '), keepCount('0'), keepCount('2.5'), keepCount('400'), keepCount('')]).toEqual([2, 365, undefined, undefined, undefined, undefined]);
  expect(['', '0', '7'].map(keepFieldBad)).toEqual([false, false, false]);
  expect(['2.5', '400', '-1'].map(keepFieldBad)).toEqual([true, true, true]);

  const user = userEvent.setup();
  renderWithProviders(<BackupAgeTab controllerId="c0000001-0000-4000-8000-000000000002" nodes={[{ node: 'pve1' } as never]} />);
  await user.click(await screen.findByText('Prune backups'));
  await user.click(screen.getByRole('combobox', { name: 'Storage (backup-capable)' }));
  await user.click(await screen.findByRole('option', { name: 'backup1' }));
  const keepLast = screen.getByLabelText('Keep last');
  const pruneNow = screen.getByRole('button', { name: /Prune now/ });
  await user.type(keepLast, '2');
  expect(pruneNow).toBeEnabled();
  await user.type(screen.getByLabelText('Keep daily'), '400');
  expect(pruneNow).toBeDisabled();
  expect(screen.getByRole('button', { name: /Preview/ })).toBeDisabled();
  expect(screen.getByLabelText('Keep daily')).toHaveAttribute('aria-invalid', 'true');
  expect(screen.getByRole('alert')).toHaveTextContent('Each keep value is a whole number from 1 to 365.');
});

it('guest cores and the intrusion time threshold carry the server limits', () => {
  const src = (p: string) => readFileSync(join(__dirname, '..', '..', '..', '..', p), 'utf8');
  expect(src('pages/hypervisor/components/dialogs/CreateGuestDialog.tsx')).toContain("cores > (kind === 'ct' ? 128 : 512)");
  expect(src('components/cameras/DetectionConfigPanel.tsx')).toMatch(/intrusion\.timeThreshold'\)\}\s+min=\{0\}\s+max=\{10\}/);
});
