// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A TrueNAS pool can be made from disks TrueNAS reports unused (storage.pool create, staged). The page checks the
 * backend's name and disk-count rules before the round trip and stages {name, layout, disks}; nothing touches the
 * appliance. A disk holding an exported pool is shown, never offered; when TrueNAS could not say which disks are
 * unused, the page falls back to the disks no pool names and says so.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { CreatePoolDialog } from '../StorageWriteActions';
import { candidateDisks, diskChoice, exportedPoolDisks, layoutMin, poolNameProblem } from '../poolCreate';
import type { StorageDisk } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

const stage = vi.hoisted(() => vi.fn());
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, stageStorageChange: stage };
});

const disk = (name: string, pool: string | null, unused: boolean | null = !pool, exported_pool: string | null = null): StorageDisk => ({
  name, type: 'HDD', model: 'TEST-DISK', serial: `SN-${name}`, size: 4_000_787_030_016, pool, vdev_type: pool ? 'MIRROR' : null,
  zfs_status: pool ? 'ONLINE' : null, read_errors: null, write_errors: null, checksum_errors: null, temperature_c: null, transfermode: '',
  unused, exported_pool,
});
// sdz: a boot disk (no listed pool names it; TrueNAS says it is in use). sdy: holds an exported pool.
const disks = [disk('sda', 'tank'), disk('sdb', null), disk('sdc', null), disk('sdz', null, false), disk('sdy', null, true, 'old-tank')];
const CTRL = '12345678-1234-4123-8123-123456789abc';

beforeEach(() => stage.mockReset().mockResolvedValue({ data: {} }));

describe('pool rules', () => {
  it('names follow ZFS', () => {
    expect(poolNameProblem('tank')).toBeNull();
    expect(poolNameProblem('data_2:a.b-c')).toBeNull();
    expect(poolNameProblem('')).toBe('required');
    expect(poolNameProblem('2tank')).toBe('characters');
    expect(poolNameProblem('my pool')).toBe('characters');
    expect(poolNameProblem('a'.repeat(51))).toBe('tooLong');
    for (const reserved of ['mirror1', 'raidz', 'draidx', 'spare', 'log', 'c0', 'boot-pool']) expect(poolNameProblem(reserved)).toBe('reserved');
    expect(poolNameProblem('logs')).toBeNull();
    expect(poolNameProblem('cache')).toBeNull();
  });

  it("offers only the disks TrueNAS reports unused, with the wizard minimums", () => {
    expect(candidateDisks(disks).map((d) => d.name)).toEqual(['sdb', 'sdc']);
    expect(exportedPoolDisks(disks).map((d) => d.name)).toEqual(['sdy']);
    expect(diskChoice(disks[3])).toBe('inUse');
    expect([layoutMin('STRIPE'), layoutMin('MIRROR'), layoutMin('RAIDZ1'), layoutMin('RAIDZ2'), layoutMin('RAIDZ3')]).toEqual([1, 2, 3, 4, 5]);
  });
});

describe('create pool dialog', () => {
  it('stages a mirror of the two free disks', async () => {
    renderWithProviders(<CreatePoolDialog controllerId={CTRL} disks={disks} open onOpenChange={vi.fn()} onStaged={vi.fn()} />);
    expect(screen.queryByRole('checkbox', { name: 'sda' })).not.toBeInTheDocument();
    expect(screen.queryByRole('checkbox', { name: 'sdz' })).not.toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: 'sdy' })).toBeDisabled();
    expect(screen.getByText('Holds the exported pool old-tank; creating a pool would destroy it')).toBeInTheDocument();
    expect(screen.queryByText(/did not say which disks are unused/)).not.toBeInTheDocument();
    expect(screen.queryByText(/is erased/)).not.toBeInTheDocument();
    fireEvent.change(screen.getByRole('textbox', { name: 'Pool name' }), { target: { value: 'backup' } });
    fireEvent.click(screen.getByRole('checkbox', { name: 'sdb' }));
    fireEvent.click(screen.getByRole('button', { name: 'Stage pool' }));
    expect(await screen.findByText('Mirror: at least 2 disks')).toBeInTheDocument();
    expect(stage).not.toHaveBeenCalled();
    // What the change costs, by name, before it is even staged.
    expect(screen.getByText(/all data on this disk is erased:/)).toHaveTextContent('erased: sdb');
    fireEvent.click(screen.getByRole('checkbox', { name: 'sdc' }));
    expect(screen.getByText(/all data on these disks is erased:/)).toHaveTextContent('erased: sdb, sdc');
    fireEvent.click(screen.getByRole('button', { name: 'Stage pool' }));
    await waitFor(() => expect(stage).toHaveBeenCalledTimes(1));
    expect(stage).toHaveBeenCalledWith({
      controllerId: CTRL, feature: 'storage.pool', operation: 'create',
      payload: { name: 'backup', layout: 'MIRROR', disks: ['sdb', 'sdc'] },
    });
  });

  it('refuses a name ZFS keeps for itself', async () => {
    renderWithProviders(<CreatePoolDialog controllerId={CTRL} disks={disks} open onOpenChange={vi.fn()} onStaged={vi.fn()} />);
    fireEvent.change(screen.getByRole('textbox', { name: 'Pool name' }), { target: { value: 'mirror' } });
    fireEvent.click(screen.getByRole('checkbox', { name: 'sdb' }));
    fireEvent.click(screen.getByRole('checkbox', { name: 'sdc' }));
    fireEvent.click(screen.getByRole('button', { name: 'Stage pool' }));
    expect(await screen.findByText(/ZFS keeps this name for itself/)).toBeInTheDocument();
    expect(stage).not.toHaveBeenCalled();
  });

  it('falls back to the disks no pool names, and says so, when TrueNAS could not say which are unused', () => {
    const unknown = [disk('sda', 'tank', null), disk('sdb', null, null), disk('sdc', null, null)];
    expect(candidateDisks(unknown).map((d) => d.name)).toEqual(['sdb', 'sdc']);
    renderWithProviders(<CreatePoolDialog controllerId={CTRL} disks={unknown} open onOpenChange={vi.fn()} onStaged={vi.fn()} />);
    expect(screen.getByText(/TrueNAS did not say which disks are unused/)).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: 'sdb' })).toBeEnabled();
  });
});
