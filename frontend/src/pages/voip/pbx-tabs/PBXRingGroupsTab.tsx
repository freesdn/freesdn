// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * PBXRingGroupsTab · ring groups table for the PBX detail page.
 *
 * Extracted from PBXDetailPage as part of the monolith breakup. Receives all
 * data via props; owns no state of its own.
 */
import { useTranslation } from 'react-i18next';
import { Users, Plus } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { ErrorState } from '@/components/ui/empty-state';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import type { RingGroup } from '../types';

export interface PBXRingGroupsTabProps {
  /** The read's error: shown with a retry in place of the empty state, so a failed read never reads as "none". */
  loadError?: unknown;
  onRetryLoad?: () => void;
  ringGroups: RingGroup[];
  rgColumns: DataTableColumn<RingGroup>[];
  rgLoading: boolean;
  onSelectRingGroup: (rg: RingGroup) => void;
  onCreate?: () => void;
}

export function PBXRingGroupsTab({
  loadError,
  onRetryLoad,
  ringGroups,
  rgColumns,
  rgLoading,
  onSelectRingGroup,
  onCreate,
}: PBXRingGroupsTabProps) {
  const { t } = useTranslation('voip');
  // The server's own rule for every change here (modules/voip/api.py).
  const mayWrite = useMayWrite('voip.manage_phones');
  // A list that is not read yet, or could not be, has no count to give.
  const groupCount = !ringGroups.length && (rgLoading || !!loadError) ? ('-' as unknown as number) : ringGroups.length;
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold">{t('PBXRingGroupsTab.heading')}</h2>
          <p className="text-sm text-muted-foreground">
            {t('PBXRingGroupsTab.configuredCount', { count: groupCount, n: groupCount })}
          </p>
        </div>
        {onCreate && (
          <Button disabled={!mayWrite} size="sm" onClick={onCreate}>
            <Plus className="h-4 w-4 mr-2" /> {t('PBXRingGroupsTab.create')}
          </Button>
        )}
      </div>
      <DataTable
        data={ringGroups}
        columns={rgColumns}
        isLoading={rgLoading}
        searchable
        itemName={t('PBXRingGroupsTab.itemName')}
        onRowClick={(row) => onSelectRingGroup(row)}
        emptyState={
          loadError ? (
            <ErrorState error={loadError} onRetry={onRetryLoad} />
          ) :
          <div className="flex flex-col items-center gap-3 py-12">
            <Users className="h-12 w-12 text-muted-foreground/30" />
            <p className="text-muted-foreground">{t('PBXRingGroupsTab.empty')}</p>
          </div>
        }
      />
    </div>
  );
}
