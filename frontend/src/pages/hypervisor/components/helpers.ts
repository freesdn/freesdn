// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Hypervisor Module - Shared Helpers
 */
import { formatSpan } from '@/lib/duration';
import { formatDateTime } from '@/lib/formatLocale';
import { formatBytes as formatByteSize } from '@/lib/bytes';
import { reviewedDiskBytes } from '@/lib/api/hypervisor';

/** A snapshot name Proxmox takes: a letter, then letters, digits, "-" or "_", at least 2 characters (its configid). */
export function snapshotNameOk(name: string): boolean {
  return /^[a-z][a-z0-9_-]+$/i.test(name);
}

/** A guest ID Proxmox takes for a new, cloned or restored guest: a whole number from 100 to 999999999. */
export function guestIdOk(raw: string): boolean {
  return /^\d+$/.test(raw.trim()) && Number(raw) >= 100 && Number(raw) <= 999999999;
}

/**
 * A guest name Proxmox takes (a VM's `name`, a container's `hostname`; its dns-name format): letters, digits and
 * hyphens, a part neither starting nor ending with a hyphen, parts joined by dots, at most 128 characters (the
 * FreeSDN API's limit). FreeSDN passes the name through, so "web server 1" was staged and failed only on Proxmox.
 */
export function guestNameOk(name: string): boolean {
  const label = '[a-z0-9](?:[a-z0-9-]*[a-z0-9])?';
  return name.length <= 128 && new RegExp(`^${label}(?:\\.${label})*$`, 'i').test(name);
}

/** A guest's tags as Proxmox lists them: separated by ";", "," or spaces. */
export function splitGuestTags(text: string): string[] {
  return text.split(/[;,\s]+/).filter(Boolean);
}

/**
 * Every tag in the text is one Proxmox takes (its pve-tag format: a letter, digit or "_", then letters, digits, "_",
 * "-", "+" or "."). FreeSDN passes tags through, so "prod!" was staged and failed only on Proxmox.
 */
export function guestTagsOk(text: string): boolean {
  return splitGuestTags(text).every((tag) => /^[a-z0-9_][a-z0-9_+.-]*$/i.test(tag));
}

export function formatBytes(bytes: number, decimals = 1): string {
  if (bytes <= 0) return '0 B';
  return formatByteSize(bytes, { decimals });
}

export function formatUptime(seconds: number): string {
  if (seconds <= 0) return '-';
  return formatSpan(seconds);
}

export function formatTimestamp(ts: string | number | null | undefined): string {
  if (!ts) return '-';
  const d = typeof ts === 'number' ? new Date(ts * 1000) : new Date(ts);
  return formatDateTime(d);
}

export function pctColor(pct: number): string {
  if (pct > 90) return 'text-destructive';
  if (pct > 75) return 'text-warning';
  return 'text-success';
}

export function progressColor(pct: number): string {
  if (pct > 90) return '[&>div]:bg-destructive';
  if (pct > 75) return '[&>div]:bg-warning';
  return '';
}

const PVE_LEVELS: Record<string, string> = { c: 'Community', b: 'Basic', s: 'Standard', p: 'Premium' };

/**
 * Proxmox answers a node's subscription level as a one-letter code (`c`, `b`, `s`, `p`), and `""` with no
 * subscription. The plan's name, Proxmox's own; an unknown code as sent; null for none (nothing to show).
 */
export function pveSubscriptionLevel(level: string | null | undefined): string | null {
  if (!level || level === 'none') return null;
  return PVE_LEVELS[level.toLowerCase()] ?? level;
}

/**
 * A pre-filled cloud-init field (user, nameserver, search domain) the operator emptied is sent as "", which the server
 * turns into Proxmox `delete=`; until 2026-12-08 it was left out and the old value stayed while the drawer said saved.
 * A field that came back empty is left out, so a read that failed can never remove a value it did not show. The
 * password, SSH keys and IP config are never pre-filled, so an empty box there means "keep".
 */
export function clearableCloudInit(value: string, current: unknown): string | undefined {
  const v = value.trim();
  if (v) return v;
  return typeof current === 'string' && current.trim() ? '' : undefined;
}

/** What a guest is called in a title or question, as Proxmox names it. */
export const guestKind = (vmType: string | undefined): 'CT' | 'VM' => (vmType === 'lxc' ? 'CT' : 'VM');

/** The disks of a guest's configuration that can grow: those with a known size. The server refuses an EFI disk, which never needs it. */
export function resizableDisks(config: Record<string, unknown>): string[] {
  return Object.keys(config)
    .filter((key) => /^(scsi|virtio|ide|sata|mp)\d+$|^rootfs$/.test(key) && reviewedDiskBytes(config, key) !== null)
    .sort((a, b) => Number(b === 'rootfs') - Number(a === 'rootfs') || a.localeCompare(b, 'en', { numeric: true }));
}

/**
 * What is wrong with a typed disk size, null when the server takes it (services/hypervisor_guest_changes.py): a whole
 * number of K, M, G or T (G when none is typed), "+" to add, and the disk has to grow.
 */
export function diskSizeProblem(size: string, currentBytes: number): 'format' | 'noGrowth' | null {
  const match = /^(\+?)(\d+)([KMGT]?)$/.exec(size);
  if (!match || size.length < 2) return 'format';
  const amount = Number(match[2]) * 1024 ** (' KMGT'.indexOf(match[3] || 'G'));
  const target = match[1] ? currentBytes + amount : amount;
  if (!Number.isSafeInteger(target)) return 'format';
  return target > currentBytes ? null : 'noGrowth';
}

/** A disk's own verdict as Proxmox passes it on: smartctl says "PASSED" for ATA and NVMe, "OK" for SAS. */
export function diskHealth(health: string | null | undefined): 'passed' | 'failed' | 'unknown' {
  const v = (health ?? '').trim().toUpperCase();
  if (!v || v === 'UNKNOWN') return 'unknown';
  return v === 'PASSED' || v === 'OK' ? 'passed' : 'failed';
}

/**
 * One SMART attribute. Proxmox passes smartctl's own verdict in `fail` ("-" never, "NOW", "Past"); without it, the
 * attribute fails at or below its threshold, and a threshold of 0 means the maker set none.
 */
export function smartVerdict(attr: { fail?: unknown; value?: unknown; threshold?: unknown }): 'passed' | 'failingNow' | 'failedPast' | 'unknown' {
  const fail = typeof attr.fail === 'string' ? attr.fail.trim().toLowerCase() : '';
  if (fail) return fail === '-' ? 'passed' : fail.includes('past') ? 'failedPast' : 'failingNow';
  const number = (raw: unknown) => (raw === null || raw === undefined || raw === '' ? NaN : Number(raw));
  const value = number(attr.value);
  const threshold = number(attr.threshold);
  if (Number.isNaN(value) || Number.isNaN(threshold)) return 'unknown';
  return threshold > 0 && value <= threshold ? 'failingNow' : 'passed';
}

/** Proxmox's guest OS codes, by the names its own console gives them. */
const OS_TYPES: Record<string, string> = {
  l24: 'Linux 2.4', l26: 'Linux', solaris: 'Solaris', wxp: 'Windows XP/2003', w2k: 'Windows 2000', w2k3: 'Windows 2003',
  w2k8: 'Windows Vista/2008', wvista: 'Windows Vista/2008', win7: 'Windows 7/2008 R2', win8: 'Windows 8/2012',
  win10: 'Windows 10/2016/2019', win11: 'Windows 11/2022/2025',
};
export const osTypeLabel = (code: string): string =>
  OS_TYPES[code.toLowerCase()] ?? code.charAt(0).toUpperCase() + code.slice(1);
