// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * One backup storage that does not answer leaves every guest without a recent backup at "Unknown". The server names it;
 * the page only said that "some" storage could not be read.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { BackupAgeTab } from '../BackupAgeTab';

const api = vi.hoisted(() => ({ getBackupAgeReport: vi.fn(), getStorage: vi.fn() }));
vi.mock('@/lib/api', async (importOriginal) => ({ ...(await importOriginal<object>()), hypervisorApi: api }));

const report = (over: object) => ({
  data: {
    threshold_hours: 24, total_vms: 1, backed_up: 0, fresh: 0, stale: 0, never_backed_up: 0, unknown: 1,
    vms: [{ vmid: 101, name: 'web', node: 'pve1', last_backup_time: null, age_hours: null, is_stale: null, status: 'unknown' }],
    ...over,
  },
});
const REASON = 'Backup inventory read failed';
beforeEach(() => { api.getStorage.mockResolvedValue({ data: [] }); });
const page = () => renderWithProviders(<BackupAgeTab controllerId="c1" nodes={[{ node: 'pve1' }] as never} />);

it('names the storage and nodes that could not be read, each once', async () => {
  api.getBackupAgeReport.mockResolvedValue(report({
    complete: false,
    read_failures: [
      { node: 'pve1', storage: 'nas-backup', reason: REASON }, { node: 'pve1', storage: 'nas-backup', reason: REASON },
      { node: 'pve2', storage: null, reason: REASON }, { node: 'cluster', storage: null, reason: REASON },
    ],
  }));
  page();
  expect(await screen.findByText('Could not be read: nas-backup on pve1, pve2, the list of nodes')).toBeInTheDocument();
});

it('counts virtual machines and containers together, and says so', async () => {
  const row = (vmid: number, vm_type: string) => ({ vmid, vm_type, name: `g${vmid}`, node: 'pve1', last_backup_time: null, age_hours: null, is_stale: null, status: 'never' });
  api.getBackupAgeReport.mockResolvedValue(report({ complete: true, read_failures: [], total_vms: 2, vms: [row(101, 'qemu'), row(301, 'lxc')] }));
  page();
  expect((await screen.findByText('Total guests')).nextElementSibling).toHaveTextContent('2');
  expect(screen.queryByText('Total VMs')).toBeNull();
});

it('says nothing of it when everything was read', async () => {
  api.getBackupAgeReport.mockResolvedValue(report({ complete: true, read_failures: [] }));
  page();
  expect(await screen.findByText('web')).toBeInTheDocument();
  expect(screen.queryByText(/could not be read/i)).not.toBeInTheDocument();
});

it('an age of 47.6 hours is two days, not "1d 24h"', async () => {
  api.getBackupAgeReport.mockResolvedValue(report({
    complete: true, read_failures: [],
    vms: [{ vmid: 101, name: 'web', node: 'pve1', last_backup_time: null, age_hours: 47.6, is_stale: true, status: 'stale' }],
  }));
  page();
  expect(await screen.findByText('2d 0h')).toBeInTheDocument();
});

it('a report that failed is said once, with one retry, and promises no data below', async () => {
  api.getBackupAgeReport.mockRejectedValue(new Error('no answer'));
  page();
  expect(await screen.findByRole('button', { name: 'Try again' })).toBeEnabled();
  expect(screen.queryByText(/data below may be stale/)).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Retry' })).not.toBeInTheDocument();
});
