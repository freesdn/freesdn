// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The rules the backend applies to a staged TrueNAS pool create (storage.pool create, c1cd86afd), checked on the
 * page so an obvious mistake is caught before the round trip. The backend checks them again when the change is
 * staged and once more at apply, where TrueNAS's own list of unused disks decides.
 */
import type { StorageDisk } from '@/lib/api';

/** One data vdev, with the TrueNAS pool wizard's minimum disk counts. */
export const POOL_LAYOUTS = [
  { value: 'STRIPE', min: 1 },
  { value: 'MIRROR', min: 2 },
  { value: 'RAIDZ1', min: 3 },
  { value: 'RAIDZ2', min: 4 },
  { value: 'RAIDZ3', min: 5 },
] as const;
export type PoolLayout = (typeof POOL_LAYOUTS)[number]['value'];
export const MAX_POOL_DISKS = 64;

export function layoutMin(layout: string): number {
  return POOL_LAYOUTS.find((l) => l.value === layout)?.min ?? 1;
}

/**
 * Why a pool name is refused, as a storage:poolDialog.nameErrors key, or null. ZFS: starts with a letter; letters,
 * digits and _ . : - only; at most 50 characters; not a name ZFS keeps for itself (mirror*, raidz*, draid*,
 * spare*, log, c followed by a digit) or TrueNAS's boot-pool.
 */
export function poolNameProblem(name: string): string | null {
  const v = name.trim();
  if (!v) return 'required';
  if (v.length > 50) return 'tooLong';
  if (!/^[A-Za-z][A-Za-z0-9_.:-]*$/.test(v)) return 'characters';
  const lower = v.toLowerCase();
  if (/^(mirror|raidz|draid|spare)/.test(lower) || lower === 'log' || /^c\d/.test(lower) || lower === 'boot-pool') return 'reserved';
  return null;
}

/**
 * Whether a disk can go in a new pool. TrueNAS's own word (`unused`, from disk.details) decides when it gave one:
 * free, or holding an exported pool a new pool would destroy, or in use (the boot disks are, though no listed pool
 * names them). When it could not say, a disk no pool on the page names is offered unconfirmed; the backend refuses
 * any disk in use when the change is applied, with nothing written.
 */
export type DiskChoice = 'free' | 'exported' | 'inUse' | 'unconfirmed';

export function diskChoice(d: StorageDisk): DiskChoice {
  if (d.unused === true) return d.exported_pool ? 'exported' : 'free';
  if (d.unused === false) return 'inUse';
  return d.pool ? 'inUse' : 'unconfirmed';
}

/** The disks a new pool may take: free, or unconfirmed when TrueNAS could not say. */
export function candidateDisks(disks: StorageDisk[]): StorageDisk[] {
  return disks.filter((d) => ['free', 'unconfirmed'].includes(diskChoice(d)));
}

/** Unused disks that still hold an exported pool: shown, never offered. */
export function exportedPoolDisks(disks: StorageDisk[]): StorageDisk[] {
  return disks.filter((d) => diskChoice(d) === 'exported');
}
