// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * RouterOS /export has no comment and cannot encrypt. Until 2026-12-08 the export dialog offered both and staged
 * `{comment, encrypted}`, which the router ignored (and the backend now refuses); the export also landed nowhere you
 * could see. The dialog now asks for an optional file name on the router and stages `{file}`, or `{}` for the
 * backend's default name.
 */
import { beforeEach, expect, it, vi, type Mock } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { MikroTikBackupTab } from '../MikroTikBackupTab';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    mikrotikApi: {
      listMikrotikBackups: vi.fn(() => Promise.resolve({ data: [] })),
      downloadBackupContent: vi.fn(),
      createBinaryBackup: vi.fn(),
      exportTextConfig: vi.fn(() => Promise.resolve({ data: {} })),
      deleteMikrotikBackup: vi.fn(),
      restoreMikrotikBackup: vi.fn(),
    },
  };
});

beforeEach(() => vi.clearAllMocks());

async function openExport() {
  renderWithProviders(<MikroTikBackupTab controllerId="c1" isActive={true} />);
  fireEvent.click(await screen.findByRole('button', { name: /Export config/i }));
  return (await screen.findByLabelText(/File name/i)) as HTMLInputElement;
}

it('offers a file name, no comment and no encryption', async () => {
  await openExport();
  expect(screen.queryByLabelText(/Comment/i)).toBeNull();
  expect(screen.queryByRole('checkbox')).toBeNull();
});

it('stages the export into the named file, without a typed .rsc', async () => {
  const file = await openExport();
  fireEvent.change(file, { target: { value: ' before-upgrade.rsc ' } });
  fireEvent.click(screen.getByRole('button', { name: 'Stage export' }));
  await waitFor(() => expect(mikrotikApi.exportTextConfig).toHaveBeenCalledWith('c1', 'before-upgrade'));
});

it('leaves the name to the backend when empty', async () => {
  await openExport();
  fireEvent.click(screen.getByRole('button', { name: 'Stage export' }));
  await waitFor(() => expect(mikrotikApi.exportTextConfig).toHaveBeenCalledWith('c1', ''));
});

it('refuses a name with a folder', async () => {
  const file = await openExport();
  fireEvent.change(file, { target: { value: 'flash/snap' } });
  expect(screen.getByRole('button', { name: 'Stage export' })).toBeDisabled();
  expect((mikrotikApi.exportTextConfig as unknown as Mock).mock.calls).toHaveLength(0);
});
