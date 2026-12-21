// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * PBXActiveCallsTab · active calls table for the PBX detail page.
 *
 * Extracted from PBXDetailPage as part of the monolith breakup. Receives all
 * data via props; owns no state of its own.
 */
import { PhoneCall, RefreshCw, Play, Radio } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Button } from '@/components/ui/button';
import { DisabledReason } from '@/components/ui/disabled-reason';
import { ErrorState } from '@/components/ui/empty-state';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import type { ActiveCall } from '../types';

export interface PBXActiveCallsTabProps {
  /** The read's error: shown with a retry in place of the empty state, so a failed read never reads as "none". */
  loadError?: unknown;
  onRetryLoad?: () => void;
  activeCalls: ActiveCall[];
  callColumns: DataTableColumn<ActiveCall>[];
  callsLoading: boolean;
  onRefresh: () => void;
  onOriginate: () => void;
  /** Why a new call cannot be placed (read-only mode refuses it), if so. */
  originateBlocked?: string;
}

export function PBXActiveCallsTab({
  loadError,
  onRetryLoad,
  activeCalls,
  callColumns,
  callsLoading,
  onRefresh,
  onOriginate,
  originateBlocked,
}: PBXActiveCallsTabProps) {
  const { t } = useTranslation('voip');
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-lg font-semibold">{t('PBXActiveCallsTab.title')}</h2>
          <p className="text-sm text-muted-foreground">
            {t('PBXActiveCallsTab.subtitle')}
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={onRefresh}>
            <RefreshCw className="h-4 w-4 mr-2" /> {t('PBXActiveCallsTab.actions.refresh')}
          </Button>
          <DisabledReason reason={originateBlocked}>
            <Button size="sm" onClick={onOriginate} disabled={!!originateBlocked}>
              <Play className="h-4 w-4 mr-2" /> {t('PBXActiveCallsTab.actions.originate')}
            </Button>
          </DisabledReason>
        </div>
      </div>
      <DataTable
        data={activeCalls}
        columns={callColumns}
        isLoading={callsLoading}
        itemName={t('PBXActiveCallsTab.itemName')}
        emptyState={
          loadError ? (
            <ErrorState error={loadError} onRetry={onRetryLoad} />
          ) :
          <div className="flex flex-col items-center gap-3 py-12">
            <PhoneCall className="h-12 w-12 text-muted-foreground/30" />
            <p className="text-muted-foreground">{t('PBXActiveCallsTab.empty.title')}</p>
            <div className="flex items-center gap-1 text-xs text-muted-foreground">
              <Radio className="h-3 w-3 animate-pulse text-success" />
              {t('PBXActiveCallsTab.empty.monitoring')}
            </div>
          </div>
        }
      />
    </div>
  );
}
