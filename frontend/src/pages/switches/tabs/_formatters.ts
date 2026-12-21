// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Shared formatters used across SwitchesPage tabs.
 *
 * Lives next to the tab files so the tabs can be extracted into siblings
 * without depending on the parent SwitchesPage file. The leading underscore
 * keeps it sorted at the top of the directory listing and signals "internal".
 */
import { formatSpan } from '@/lib/duration';
import { relativeTime } from '@/lib/relativeTime';
import { formatBytes as formatByteSize } from '@/lib/bytes';
import { formatDecimal } from '@/lib/number';

export const formatUptime = (seconds?: number) => {
  if (seconds == null) return '-';
  return formatSpan(seconds);
};

export const formatBytes = (bytes: number) => {
  return formatByteSize(bytes, { fixed: true });
};

export const formatSpeed = (speed?: number) => {
  if (!speed) return '-';
  if (speed >= 10000) return '10 Gbps';
  if (speed >= 2500) return '2.5 Gbps';
  if (speed >= 1000) return '1 Gbps';
  return `${speed} Mbps`;
};

export const formatActivity = (bytesPerSec?: number) => {
  if (bytesPerSec == null) return '-';
  if (bytesPerSec < 1024) return `${bytesPerSec.toFixed(0)} B/s`;
  if (bytesPerSec < 1024 * 1024) return `${formatDecimal((bytesPerSec / 1024), 1)} KB/s`;
  return `${formatDecimal((bytesPerSec / (1024 * 1024)), 1)} MB/s`;
};

export const formatTimeAgo = (iso?: string) => relativeTime(iso) ?? '-';

export const getUtilizationColor = (pct: number): string => {
  if (!Number.isFinite(pct) || pct <= 0) return 'bg-emerald-500';
  if (pct > 80) return 'bg-red-500';
  if (pct > 60) return 'bg-orange-500';
  if (pct > 40) return 'bg-yellow-500';
  if (pct > 20) return 'bg-emerald-400';
  return 'bg-emerald-500';
};

export const getPoeClassLabel = (poeClass?: number): string | null => {
  if (poeClass == null) return null;
  if (poeClass <= 3) return '802.3af';
  if (poeClass <= 4) return '802.3at';
  if (poeClass <= 8) return '802.3bt';
  return `Class ${poeClass}`;
};

export const getStatusColor = (status: string) => {
  switch (status) {
    case 'up':
    case 'online':
    case 'forwarding':
    case 'delivering':
      return 'bg-success';
    case 'down':
    case 'searching':
      return 'bg-warning';
    case 'disabled':
    case 'blocking':
      return 'bg-muted-foreground';
    case 'fault':
    case 'offline':
      return 'bg-destructive';
    default:
      return 'bg-muted-foreground';
  }
};
