// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * PBXExtensionsTab · extensions table for the PBX detail page.
 *
 * Extracted from PBXDetailPage as part of the monolith breakup. Receives all
 * data via props; owns no state of its own.
 */
import { useTranslation } from 'react-i18next';
import { Phone, RefreshCw, Plus } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import type { Extension } from '../types';

export interface PBXExtensionsTabProps {
  /** The read's error: shown with a retry in place of the empty state, so a failed read never reads as "none". */
  loadError?: unknown;
  onRetryLoad?: () => void;
  extensions: Extension[];
  extensionColumns: DataTableColumn<Extension>[];
  extLoading: boolean;
  onRefresh: () => void;
  onCreate: () => void;
  onSelectExtension: (ext: Extension) => void;
  onSync: () => void;
}

export function PBXExtensionsTab({
  loadError,
  onRetryLoad,
  extensions,
  extensionColumns,
  extLoading,
  onRefresh,
  onCreate,
  onSelectExtension,
  onSync,
}: PBXExtensionsTabProps) {
  const { t } = useTranslation('voip');
  // The server's own rule for every change here (modules/voip/api.py).
  const mayWrite = useMayWrite('voip.manage_phones');
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold">{t('PBXExtensionsTab.heading')}</h2>
          <p className="text-sm text-muted-foreground">
            {t('PBXExtensionsTab.countSummary', { count: !extensions.length && (extLoading || !!loadError) ? ('-' as unknown as number) : extensions.length })}
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={onRefresh}>
            <RefreshCw className="h-4 w-4 mr-2" /> {t('PBXExtensionsTab.actions.refresh')}
          </Button>
          <Button disabled={!mayWrite} size="sm" onClick={onCreate}>
            <Plus className="h-4 w-4 mr-2" /> {t('PBXExtensionsTab.actions.create')}
          </Button>
        </div>
      </div>
      <DataTable
        data={extensions}
        columns={extensionColumns}
        isLoading={extLoading}
        searchable
        itemName={t('PBXExtensionsTab.itemName')}
        onRowClick={(row) => onSelectExtension(row)}
        emptyState={
          loadError ? (
            <ErrorState error={loadError} onRetry={onRetryLoad} />
          ) :
          <EmptyState
            icon={Phone}
            title={t('PBXExtensionsTab.empty.title')}
            action={mayWrite ? { label: t('PBXExtensionsTab.empty.syncAction'), onClick: onSync, icon: RefreshCw } : undefined}
          />
        }
      />
    </div>
  );
}
