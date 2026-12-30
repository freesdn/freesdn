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
import { formatDateTime } from '@/lib/formatLocale';
import { relativeTime } from '@/lib/relativeTime';
import { formatBytes as formatByteSize } from '@/lib/bytes';
import { formatDecimal, formatMeasure } from '@/lib/number';

export const formatUptime = (seconds?: number | null) => {
  if (seconds == null) return '-';
  return formatSpan(seconds);
};

/** Watts, or "-" when the switch did not report them: "0.0W" would be a reading. */
export const formatWatts = (watts?: number | null) => (watts == null ? '-' : `${formatDecimal(watts, 1)} W`);

/** The use as a percentage of the budget; null when the switch did not report both. */
export const poeShare = (s: { poe_used: number | null; poe_budget: number | null }): number | null => {
  if (s.poe_used == null || s.poe_budget == null) return null;
  return s.poe_budget > 0 ? (s.poe_used / s.poe_budget) * 100 : 0;
};

export const formatBytes = (bytes: number) => {
  return formatByteSize(bytes, { fixed: true });
};

export const formatSpeed = (speed?: number) => {
  if (!speed) return '-';
  return speed >= 1000 ? formatMeasure(speed / 1000, 'Gbps') : formatMeasure(speed, 'Mbps');
};

export const formatActivity = (bytesPerSec?: number) => {
  if (bytesPerSec == null) return '-';
  if (bytesPerSec < 1024) return `${bytesPerSec.toFixed(0)} B/s`;
  if (bytesPerSec < 1024 * 1024) return `${formatDecimal((bytesPerSec / 1024), 1)} KB/s`;
  return `${formatDecimal((bytesPerSec / (1024 * 1024)), 1)} MB/s`;
};

/** The time of a controller's event. Omada sends milliseconds, others seconds or a text: read as seconds, an event of
 *  today was shown in the year 58000. */
export const formatEventTime = (value?: number | string | null) => {
  if (value == null || value === '' || value === 0) return '-';
  const n = Number(value);
  return formatDateTime(new Date(Number.isNaN(n) ? value : n < 1e11 ? n * 1000 : n));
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
