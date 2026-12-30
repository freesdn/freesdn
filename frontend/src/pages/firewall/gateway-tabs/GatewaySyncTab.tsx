// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewaySyncTab · sync history table for the gateway detail page.
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Receives all
 * data and the sync mutation via props; owns no state of its own.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { Loader2, RefreshCw } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { useGatewayReadNotice } from './useGatewayNotSupported';

export interface GatewaySyncTabProps {
  syncLogs: any[];
  syncLogsLoading: boolean;
  syncLogColumns: DataTableColumn<any>[];
  onSync: () => void;
  isSyncing: boolean;
}

export function GatewaySyncTab({
  syncLogs,
  syncLogsLoading,
  syncLogColumns,
  onSync,
  isSyncing,
}: GatewaySyncTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const readNotice = useGatewayReadNotice();
  return (
    <Card className="border-border/50">
      <CardHeader className="pb-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 flex-1 basis-40">
            <CardTitle>{t('GatewaySyncTab.title')}</CardTitle>
            <CardDescription>{t('GatewaySyncTab.description')}</CardDescription>
          </div>
          <Button
            variant="outline"
            size="sm"
            onClick={onSync}
            disabled={!mayWrite || isSyncing}
          >
            {isSyncing ? <Loader2 className="h-4 w-4 animate-spin mr-1" /> : <RefreshCw className="h-4 w-4 mr-1" />}
            {t('GatewaySyncTab.actions.syncNow')}
          </Button>
        </div>
      </CardHeader>
      <DataTable data={syncLogs} emptyState={readNotice('sync-logs') ?? <p role="status" className="py-8 text-center text-sm text-muted-foreground">{t('GatewaySyncTab.empty')}</p>} columns={syncLogColumns} isLoading={syncLogsLoading} embedded />
    </Card>
  );
}
