// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * PBXIvrTab · IVR menus table for the PBX detail page.
 *
 * Extracted from PBXDetailPage as part of the monolith breakup. Receives all
 * data via props; owns no state of its own.
 */
import { Layers } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { ErrorState } from '@/components/ui/empty-state';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import type { IVR } from '../types';

export interface PBXIvrTabProps {
  /** The read's error: shown with a retry in place of the empty state, so a failed read never reads as "none". */
  loadError?: unknown;
  onRetryLoad?: () => void;
  ivrs: IVR[];
  ivrColumns: DataTableColumn<IVR>[];
  ivrLoading: boolean;
  onSelectIVR: (ivr: IVR) => void;
}

export function PBXIvrTab({
  loadError,
  onRetryLoad,
  ivrs,
  ivrColumns,
  ivrLoading,
  onSelectIVR,
}: PBXIvrTabProps) {
  const { t } = useTranslation('voip');
  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-lg font-semibold">{t('PBXIvrTab.heading')}</h2>
        <p className="text-sm text-muted-foreground">{t('PBXIvrTab.description')}</p>
      </div>
      <DataTable
        data={ivrs}
        columns={ivrColumns}
        isLoading={ivrLoading}
        searchable
        itemName={t('PBXIvrTab.itemName')}
        onRowClick={(row) => onSelectIVR(row)}
        emptyState={
          loadError ? (
            <ErrorState error={loadError} onRetry={onRetryLoad} />
          ) :
          <div className="flex flex-col items-center gap-3 py-12">
            <Layers className="h-12 w-12 text-muted-foreground/30" />
            <p className="text-muted-foreground">{t('PBXIvrTab.empty')}</p>
          </div>
        }
      />
    </div>
  );
}
