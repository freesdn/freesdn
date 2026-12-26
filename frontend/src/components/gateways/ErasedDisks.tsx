// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { AlertTriangle } from 'lucide-react';
import type { PendingChangeResponse } from '@/lib/api';

/** The disks a staged change erases: a new TrueNAS pool takes its disks whole. */
export function disksErasedBy(change: Pick<PendingChangeResponse, 'feature' | 'operation' | 'payload'>): string[] {
  if (!/^(truenas\.)?storage\.pool$/.test(change.feature) || change.operation !== 'create') return [];
  const disks = (change.payload as { disks?: unknown } | null | undefined)?.disks;
  return Array.isArray(disks) ? disks.map(String) : [];
}

/** Says which disks lose their data, by name. Shows nothing without a disk. */
export function ErasedDisks({ names }: { names: string[] }) {
  const { t } = useTranslation('common');
  if (names.length === 0) return null;
  return (
    <div className="flex items-start gap-2 rounded border border-destructive/40 bg-destructive/10 p-2 text-sm text-foreground">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" aria-hidden />
      <p className="min-w-0 break-words">
        {t('PendingChangesDrawer.confirmApply.erasesDisks', { count: names.length })}{' '}
        <span className="font-mono">{names.join(', ')}</span>
      </p>
    </div>
  );
}
