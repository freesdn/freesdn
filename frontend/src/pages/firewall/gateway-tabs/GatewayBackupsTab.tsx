// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewayBackupsTab · gateway configuration backups + running-vs-backup diff.
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Owns the
 * backupColumns definition (only used here) and receives all data + the
 * create/revert/delete/download callbacks via props.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Activity, Archive, Download, RefreshCw, RotateCcw, Trash2 } from 'lucide-react';
import { useMayExportConfig, useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import type { GatewayBackupMetadata } from '@/lib/gateway-backup-inventory';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { useRowButtonName } from '../rowButtonName';
import { useGatewayNotSupported } from './useGatewayNotSupported';
import { GatewayReturnedNone } from './GatewayLiveReadNotice';
import { formatDateTime } from '@/lib/formatLocale';
import { formatBytes } from '@/lib/bytes';
import { formatDecimal } from '@/lib/number';

/** The gateway's own time in the reader's locale; a value that is not a date as sent. */
function savedAt(timestamp: string | null | undefined): string {
  if (!timestamp) return '-';
  const at = Date.parse(timestamp);
  return Number.isFinite(at) ? formatDateTime(at) : timestamp;
}

export interface GatewayBackupsTabProps {
  backups: GatewayBackupMetadata[] | null;
  backupsLoading: boolean;
  onRetryBackups?: () => void;
  onRevertBackup: (filename: string) => void;
  onDeleteBackup: (filename: string) => void;
  /** Left out for a vendor whose adapter cannot download its configuration (pfSense). */
  onDownloadConfig?: () => void;
  isDownloadingConfig?: boolean;
  configDiffData: any;
  configDiffLoading: boolean;
  configDiffError?: boolean;
  onRetryConfigDiff?: () => void;
}

export function GatewayBackupsTab({
  backups,
  backupsLoading,
  onRetryBackups,
  onRevertBackup,
  onDeleteBackup,
  onDownloadConfig,
  isDownloadingConfig = false,
  configDiffData,
  configDiffLoading,
  configDiffError = false,
  onRetryConfigDiff,
}: GatewayBackupsTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  // The configuration file is for super admins: it holds every secret of the gateway.
  const mayDownload = useMayExportConfig();
  const notSupported = useGatewayNotSupported();
  const named = useRowButtonName();
  // Revert confirmation, destructive overwrite of running config.
  const [pendingRevert, setPendingRevert] = useState<{ filename: string; inventory: GatewayBackupMetadata[] } | null>(null);
  const canRevert = !backupsLoading && backups !== null && pendingRevert?.inventory === backups
    && backups.some((backup) => backup.filename === pendingRevert.filename);
  useEffect(() => { setPendingRevert(null); }, [backups, backupsLoading]);

  const backupColumns: DataTableColumn<GatewayBackupMetadata>[] = [
    { id: 'filename', header: t('GatewayBackupsTab.columns.filename'), accessorFn: (r) => r.filename, sortable: true },
    // OPNsense sends `time_iso`; the raw value stays in the tooltip.
    { id: 'date', header: t('GatewayBackupsTab.columns.date'), accessorFn: (r) => r.timestamp, className: 'min-w-32', cell: (r) => (
      <span className="text-sm" title={r.timestamp || undefined}>{savedAt(r.timestamp)}</span>
    )},
    { id: 'size', header: t('GatewayBackupsTab.columns.size'), accessorFn: (r) => r.size_bytes, cell: (r) => (
      <span title={t('GatewayBackupsTab.sizeExact', { bytes: formatDecimal(r.size_bytes, 0) })}>{formatBytes(r.size_bytes)}</span>
    )},
    { id: 'actions', header: '', cell: (r) => (
      <div className="flex gap-1">
        <Button disabled={!mayWrite} variant="ghost" size="sm" {...named(t('GatewayBackupsTab.actions.revert'), r.filename)} onClick={() => { if (backups && !backupsLoading) setPendingRevert({ filename: r.filename, inventory: backups }); }}>
          <RotateCcw className="h-3.5 w-3.5 mr-1" /> {t('GatewayBackupsTab.actions.revert')}
        </Button>
        <Button disabled={!mayWrite} variant="ghost" size="sm" aria-label={t('GatewayBackupsTab.actions.deleteBackup', { filename: r.filename })} title={t('GatewayBackupsTab.actions.deleteBackup', { filename: r.filename })} onClick={() => { if (backups && !backupsLoading) onDeleteBackup(r.filename); }}>
          <Trash2 className="h-3.5 w-3.5 text-destructive" />
        </Button>

      </div>
    )},
  ];

  return (
    <>
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2"><Archive className="h-4 w-4" /> {t('GatewayBackupsTab.backups.title')}</CardTitle>
              <CardDescription>{t('GatewayBackupsTab.backups.description')}</CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {onDownloadConfig && (
                <Button variant="outline" size="sm" onClick={onDownloadConfig} disabled={!mayDownload || isDownloadingConfig} aria-busy={isDownloadingConfig}>
                  <Download className="h-4 w-4 mr-1" />
                  {t('GatewayBackupsTab.actions.exportConfig', { defaultValue: 'Export configuration' })}
                </Button>
              )}
            </div>
          </div>
          <p role="status" className="text-sm text-muted-foreground">
            {t('GatewayBackupsTab.backups.creationUnsupported')}
          </p>
          {onDownloadConfig && mayWrite && !mayDownload && (
            <p className="text-sm text-muted-foreground">{t('GatewayDetailPage.roleNotes.export')}</p>
          )}
        </CardHeader>
        {backupsLoading ? (
          <CardContent><p role="status" className="flex items-center gap-2 text-sm text-muted-foreground">
            <RefreshCw className="h-4 w-4 animate-spin" /> {t('GatewayBackupsTab.backups.loading')}
          </p></CardContent>
        ) : notSupported('backups') ? (
          <CardContent>{notSupported('backups')}</CardContent>
        ) : backups === null ? (
          <CardContent className="space-y-3">
            <p role="status" className="text-sm text-muted-foreground">{t('GatewayBackupsTab.backups.unavailable')}</p>
            {onRetryBackups && <Button variant="outline" size="sm" onClick={onRetryBackups}>
              <RefreshCw className="h-4 w-4 mr-1" /> {t('GatewayBackupsTab.backups.retry')}
            </Button>}
          </CardContent>
        ) : <DataTable data={backups} emptyState={notSupported('backups') ?? <div className="py-8 text-center"><GatewayReturnedNone /></div>} columns={backupColumns} embedded />}
      </Card>

      {/* ─── Config Diff ──────────────────────────────────────── */}
      {/* Not asked and not shown without the right: the refusal read like a gateway that did not answer. */}
      {mayDownload && (
        <Card className="border-border/50">
          <CardHeader className="pb-4">
            <CardTitle className="flex items-center gap-2"><Activity className="h-4 w-4" /> {t('GatewayBackupsTab.diff.title')}</CardTitle>
            <CardDescription>{t('GatewayBackupsTab.diff.description')}</CardDescription>
          </CardHeader>
          {configDiffLoading ? (
            <CardContent><div className="flex items-center gap-2 text-muted-foreground"><RefreshCw className="h-4 w-4 animate-spin" /> {t('GatewayBackupsTab.diff.generating')}</div></CardContent>
          ) : (() => {
            const diff = configDiffData?.data;
            const comparable = !configDiffError
              && diff?.comparison_available === true
              && typeof diff.has_changes === 'boolean'
              && Array.isArray(diff.diff_lines)
              && diff.diff_lines.every((line: unknown) => typeof line === 'string')
              && diff.has_changes === (diff.diff_lines.length > 0)
              && Number.isInteger(diff.current_size) && diff.current_size > 0
              && Number.isInteger(diff.backup_size) && diff.backup_size > 0;
            if (notSupported('config-diff')) return <CardContent>{notSupported('config-diff')}</CardContent>;
            if (!comparable) {
              return (
                <CardContent className="space-y-3">
                  <p role="status" className="text-sm text-muted-foreground">
                    {t('GatewayBackupsTab.diff.unavailable', {
                      defaultValue: 'Comparison unavailable. Both configuration documents must be retrieved successfully; no conclusion about changes can be made.',
                    })}
                  </p>
                  {onRetryConfigDiff && (
                    <Button variant="outline" size="sm" onClick={onRetryConfigDiff}>
                      <RefreshCw className="h-4 w-4 mr-1" />
                      {t('GatewayBackupsTab.diff.retry', { defaultValue: 'Retry comparison' })}
                    </Button>
                  )}
                </CardContent>
              );
            }
            const lines = diff.diff_lines as string[];
            return (
              <CardContent className="space-y-3">
                <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
                  <Badge variant={diff.has_changes ? 'destructive' : 'default'}>{diff.has_changes ? t('GatewayBackupsTab.diff.changesDetected') : t('GatewayBackupsTab.diff.noChanges')}</Badge>
                  {/* Counted here: the server's own `summary` is an English sentence. */}
                  {diff.has_changes && (
                    <span className="text-muted-foreground">
                      {t('GatewayBackupsTab.diff.lines', {
                        added: formatDecimal(lines.filter((line) => line.startsWith('+') && !line.startsWith('+++')).length, 0),
                        removed: formatDecimal(lines.filter((line) => line.startsWith('-') && !line.startsWith('---')).length, 0),
                      })}
                    </span>
                  )}
                </div>
                {typeof diff.compared_with?.filename === 'string' && (
                  <p className="text-sm text-muted-foreground">
                    {t('GatewayBackupsTab.diff.comparedWith', {
                      timestamp: savedAt(diff.compared_with.timestamp),
                      description: diff.compared_with.description || diff.compared_with.filename,
                      defaultValue: 'Compared with the configuration saved {{timestamp}}: {{description}}',
                    })}
                  </p>
                )}
                {/* The server stops after a fixed number of lines, and the counts above are of those lines only. */}
                {diff.truncated === true && (
                  <p role="status" className="text-sm text-warning">
                    {t('GatewayBackupsTab.diff.cut', { shown: formatDecimal(lines.length, 0) })}
                  </p>
                )}
                {diff.diff_lines && diff.diff_lines.length > 0 && (
                  <pre className="text-xs bg-muted p-3 rounded-lg overflow-auto max-h-[400px] font-mono">
                    {diff.diff_lines.map((line: string, i: number) => (
                      <div key={i} className={
                        line.startsWith('+') && !line.startsWith('+++') ? 'text-success' :
                        line.startsWith('-') && !line.startsWith('---') ? 'text-destructive' :
                        line.startsWith('@@') ? 'text-info' :
                        'text-muted-foreground'
                      }>{line}</div>
                    ))}
                  </pre>
                )}
              </CardContent>
            );
          })()}
        </Card>
      )}

      {/* Revert Backup Confirmation */}
      <AlertDialog open={canRevert} onOpenChange={(o) => { if (!o) setPendingRevert(null); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('GatewayBackupsTab.revertDialog.title')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('GatewayBackupsTab.revertDialog.prefix')} <strong>{pendingRevert?.filename}</strong>{t('GatewayBackupsTab.revertDialog.suffix')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('GatewayBackupsTab.actions.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (canRevert && pendingRevert) onRevertBackup(pendingRevert.filename);
                setPendingRevert(null);
              }}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {t('GatewayBackupsTab.actions.revert')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
