// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * ScanProgress - Live scan progress display with phase indicators.
 */

import { useState, useEffect } from 'react';
import {
  Radar,
  CheckCircle,
  XCircle,
  StopCircle,
  Loader2,
} from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Progress } from '@/components/ui/progress';
import { useTranslation } from 'react-i18next';
import { cn } from '@/lib/utils';
import type { ScanProgress as ScanProgressType } from '@/lib/api';
import { humanizeValue } from '@/lib/statusText';
import { formatPercent } from '@/lib/number';

interface ScanProgressProps {
  progress: ScanProgressType;
  onCancel: () => void;
  onViewResults?: () => void;
}

const PHASE_LABEL_KEYS: Record<string, string> = {
  protocol_discovery: 'protocolDiscovery',
  port_scanning: 'portScanning',
  service_probing: 'serviceProbing',
  hostname_resolution: 'hostnameResolution',
};

function formatDuration(seconds: number): string {
  const m = Math.floor(seconds / 60);
  const s = Math.floor(seconds % 60);
  return `${m}:${s.toString().padStart(2, '0')}`;
}

export default function ScanProgress({ progress, onCancel, onViewResults }: ScanProgressProps) {
  const { t } = useTranslation('common');
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    if (progress.status !== 'running') return;
    const t = setInterval(() => setElapsed((e) => e + 1), 1000);
    return () => clearInterval(t);
  }, [progress.status]);

  // Reset elapsed when a new scan starts
  useEffect(() => {
    if (progress.status === 'running') {
      setElapsed(progress.elapsed_seconds ?? 0);
    }
  }, [progress.scan_id, progress.status, progress.elapsed_seconds]);

  const getStatusIcon = () => {
    switch (progress.status) {
      case 'running':
        return <Radar className="h-5 w-5 text-primary animate-pulse" />;
      case 'completed':
        return <CheckCircle className="h-5 w-5 text-success" />;
      case 'failed':
        return <XCircle className="h-5 w-5 text-destructive" />;
      case 'cancelled':
        return <StopCircle className="h-5 w-5 text-warning" />;
      default:
        return <Loader2 className="h-5 w-5 animate-spin" />;
    }
  };

  const getStatusBadge = () => {
    const variants: Record<string, string> = {
      running: 'bg-info/10 text-info border-info/20',
      completed: 'bg-success/10 text-success border-success/20',
      failed: 'bg-destructive/10 text-destructive border-destructive/20',
      cancelled: 'bg-warning/10 text-warning border-warning/20',
    };
    const statusLabels: Record<string, string> = {
      pending: t('ScanHistoryPanel.status.pending'),
      running: t('ScanProgress.status.running'),
      completed: t('ScanProgress.status.completed'),
      failed: t('ScanProgress.status.failed'),
      cancelled: t('ScanProgress.status.cancelled'),
    };
    return (
      <Badge
        variant="outline"
        className={cn(variants[progress.status] || '')}
      >
        {statusLabels[progress.status || 'pending'] || humanizeValue(progress.status)}
      </Badge>
    );
  };

  const pct = progress.progress ?? progress.phase_progress ?? 0;
  const totalHosts = progress.total_hosts ?? 0;
  const scannedHosts = progress.scanned_hosts ?? 0;
  const devicesFound = progress.devices_found ?? progress.discovered_hosts ?? 0;

  return (
    <Card className="border-primary/30">
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            {getStatusIcon()}
            <CardTitle className="text-base">{t('ScanProgress.title')}</CardTitle>
          </div>
          {getStatusBadge()}
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        {/* Progress bar */}
        <div className="space-y-1">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>
              {(PHASE_LABEL_KEYS[progress.current_phase || '']
                ? t(`ScanProgress.phases.${PHASE_LABEL_KEYS[progress.current_phase || '']}`)
                : progress.current_activity) || t('ScanProgress.scanning')}
            </span>
            <span>{formatPercent(pct, 0)}</span>
          </div>
          <Progress value={pct} className="h-2" aria-label={t('ScanProgress.scanning')} />
        </div>

        {/* Current activity */}
        {progress.current_activity && progress.status === 'running' && (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="h-3 w-3 animate-spin" />
            <span>{progress.current_activity}</span>
          </div>
        )}

        {/* Stats grid */}
        <div className="grid grid-cols-3 gap-4">
          <div className="text-center">
            <p className="text-2xl font-bold">{scannedHosts}</p>
            <p className="text-xs text-muted-foreground">
              {totalHosts > 0
                ? t('ScanProgress.stats.scannedOf', { total: totalHosts })
                : t('ScanProgress.stats.scanned')}
            </p>
          </div>
          <div className="text-center">
            <p className="text-2xl font-bold text-success">{devicesFound}</p>
            <p className="text-xs text-muted-foreground">{t('ScanProgress.stats.found')}</p>
          </div>
          <div className="text-center">
            <p className="text-2xl font-bold">{formatDuration(elapsed)}</p>
            <p className="text-xs text-muted-foreground">{t('ScanProgress.stats.elapsed')}</p>
          </div>
        </div>

        {/* Errors */}
        {progress.errors && progress.errors.length > 0 && (
          <div className="p-3 rounded-lg bg-destructive/10 border border-destructive/20">
            <p className="text-sm font-medium text-destructive mb-1">
              {t('ScanProgress.errors.heading', { count: progress.errors.length })}
            </p>
            {progress.errors.slice(0, 5).map((err, i) => (
              <p key={i} className="text-xs text-destructive">{err}</p>
            ))}
            {progress.errors.length > 5 && (
              <p className="text-xs text-destructive">{t('ScanProgress.errors.more', { count: progress.errors.length - 5 })}</p>
            )}
          </div>
        )}

        {/* Actions */}
        <div className="flex items-center gap-3 pt-2">
          {progress.status === 'running' && (
            <Button variant="destructive" size="sm" onClick={onCancel}>
              {t('ScanProgress.actions.cancelScan')}
            </Button>
          )}
          {(progress.status === 'completed' || progress.status === 'cancelled') && onViewResults && (
            <Button size="sm" onClick={onViewResults}>
              {t('ScanProgress.actions.viewResults', { count: devicesFound })}
            </Button>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
