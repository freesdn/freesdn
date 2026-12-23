// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Hypervisor Module - Ceph Tab
 * Displays Ceph cluster status, storage usage, OSDs, pools, and monitors.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { HardDrive, CheckCircle, XCircle, Database, Server } from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Progress } from '@/components/ui/progress';
import { Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import { hypervisorApi } from '@/lib/api';
import { getApiErrorMessage, parseApiError } from '@/lib/api/errors';
import { formatBytes } from './helpers';
import { formatDecimal, formatPercent } from '@/lib/number';

import { pollUntilFinal } from '@/lib/api/liveRead';
interface CephTabProps {
  controllerId: string;
  nodes: { node: string; status: string }[];
}

function healthBadge(health: string | undefined, t: (key: string) => string) {
  if (!health) return <Badge variant="secondary">{t('CephTab.status.unknown')}</Badge>;
  if (health === 'HEALTH_OK') {
    return <Badge className="bg-success text-success-foreground">{health}</Badge>;
  }
  if (health === 'HEALTH_WARN') {
    return <Badge className="bg-warning text-warning-foreground">{health}</Badge>;
  }
  return <Badge variant="destructive">{health}</Badge>;
}

export function CephTab({ controllerId, nodes }: CephTabProps) {
  const { t } = useTranslation('hypervisor');
  // Any node with Ceph can answer for the cluster: ask the online ones in turn, not the first of the list.
  const online = nodes.filter((n) => n.status === 'online');
  const candidates = (online.length ? online : nodes).map((n) => n.node);

  // Ceph status (high-level cluster health + usage)
  const {
    data: statusResp,
    isLoading: statusLoading,
    isError: statusError,
    error: statusFailure,
    refetch: refetchStatus,
  } = useQuery({
    queryKey: ['hypervisor', 'ceph-status', controllerId, candidates],
    queryFn: async () => {
      let failure: unknown;
      for (const node of candidates) {
        try {
          return { node, status: (await hypervisorApi.getCephStatus(controllerId, node)).data };
        } catch (error) {
          // "No Ceph on this node" (404) says less than a read that broke, so that one is what the page shows.
          if (failure === undefined || parseApiError(error).status !== 404) failure = error;
        }
      }
      throw failure;
    },
    enabled: !!controllerId && candidates.length > 0,
    refetchInterval: pollUntilFinal(30_000),
  });
  const cephStatus = statusResp?.status;
  const queryNode = statusResp?.node ?? candidates[0] ?? '';

  // Ceph detail (OSDs, pools, mons, mds, crush_rules)
  const {
    data: detailResp,
    isLoading: detailLoading,
    isError: detailError,
    error: detailFailure,
    refetch: refetchDetail,
  } = useQuery({
    queryKey: ['hypervisor', 'ceph-detail', controllerId, queryNode],
    queryFn: () => hypervisorApi.getCephDetail(controllerId, queryNode),
    enabled: !!controllerId && !!queryNode && !statusLoading,
    refetchInterval: pollUntilFinal(30_000),
  });
  const detail: any = detailResp?.data || {};
  const osds: any[] = detail.osds || [];
  const pools: any[] = detail.pools || [];
  // The API field is `monitors` (CephDetailResponse.monitors). Neither `mons`
  // nor `mon` has ever existed on the payload, so the Monitors table always
  // rendered empty.
  const mons: any[] = detail.monitors || [];

  // A part that could not be read is null and named in `unavailable` (an older backend: null only). Left out in silence
  // it read as a cluster without OSDs, pools or monitors.
  const unread = (['osds', 'pools', 'monitors'] as const).filter(
    (part) => detailResp && (detail[part] === null || detail.unavailable?.includes(part)),
  );

  if (nodes.length === 0) {
    return (
      <EmptyState
        icon={HardDrive}
        title={t('CephTab.empty.noNodes.title')}
        description={t('CephTab.empty.noNodes.description')}
      />
    );
  }

  if (statusLoading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-40" />
        <Skeleton className="h-64" />
      </div>
    );
  }

  // The API answers 404 for "this node gave no Ceph status"; anything else is a read that failed.
  if (statusError && parseApiError(statusFailure).status !== 404) {
    return <ErrorState error={statusFailure} onRetry={() => void refetchStatus()} />;
  }

  if (statusError && (detailError || (!detailLoading && osds.length === 0 && pools.length === 0 && mons.length === 0))) {
    return (
      <EmptyState
        icon={HardDrive}
        title={t('CephTab.empty.notAvailable.title')}
        description={t('CephTab.empty.notAvailable.description', { reason: getApiErrorMessage(statusFailure, t('CephTab.empty.notAvailable.title')) })}
      />
    );
  }

  return (
    <div className="space-y-6">
      {/* ── Status Card ───────────────────────────────────────────────── */}
      {statusLoading ? (
        <Skeleton className="h-40" />
      ) : statusError || !cephStatus ? (
        <EmptyState
          icon={HardDrive}
          title={t('CephTab.empty.statusUnavailable.title')}
          description={t('CephTab.empty.statusUnavailable.description')}
        />
      ) : (
        <Card>
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardTitle className="text-base flex items-center gap-2">
                <HardDrive className="h-5 w-5 text-muted-foreground" />
                {t('CephTab.status.clusterStatus')}
              </CardTitle>
              {healthBadge(cephStatus.health, t)}
            </div>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
              <div>
                <p className="text-xs text-muted-foreground">{t('CephTab.status.osds')}</p>
                <p className="text-sm font-medium">
                  {t('CephTab.status.osdSummary', {
                    total: cephStatus.num_osds,
                    up: cephStatus.num_osds_up,
                    in: cephStatus.num_osds_in,
                  })}
                </p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">{t('CephTab.status.pgs')}</p>
                <p className="text-sm font-medium">{cephStatus.num_pgs}</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">{t('CephTab.status.pools')}</p>
                <p className="text-sm font-medium">{cephStatus.num_pools}</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">{t('CephTab.status.usage')}</p>
                <p className="text-sm font-medium">{formatPercent(cephStatus.used_percent, 1)}</p>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* ── Storage Card ──────────────────────────────────────────────── */}
      {cephStatus && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base flex items-center gap-2">
              <Database className="h-5 w-5 text-muted-foreground" />
              {t('CephTab.storage.title')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 mb-4">
              <div>
                <p className="text-xs text-muted-foreground">{t('CephTab.storage.used')}</p>
                <p className="text-sm font-medium">{formatBytes(cephStatus.used_bytes)}</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">{t('CephTab.storage.available')}</p>
                <p className="text-sm font-medium">{formatBytes(cephStatus.avail_bytes)}</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">{t('CephTab.storage.total')}</p>
                <p className="text-sm font-medium">{formatBytes(cephStatus.total_bytes)}</p>
              </div>
            </div>
            <div className="space-y-1">
              <div className="flex justify-between text-xs text-muted-foreground">
                <span>{t('CephTab.storage.capacity')}</span>
                <span>
                  {formatBytes(cephStatus.used_bytes)} / {formatBytes(cephStatus.total_bytes)} (
                  {formatPercent(cephStatus.used_percent, 1)})
                </span>
              </div>
              <Progress
                value={cephStatus.used_percent}
                className={`h-2 ${
                  cephStatus.used_percent > 85
                    ? '[&>div]:bg-destructive'
                    : cephStatus.used_percent > 70
                      ? '[&>div]:bg-warning'
                      : ''
                }`}
              />
            </div>
          </CardContent>
        </Card>
      )}

      {!detailLoading && detailError && !statusError && (
        <ErrorState variant="compact" error={detailFailure} onRetry={() => void refetchDetail()} />
      )}
      {unread.length > 0 && (
        <p role="status" className="rounded-md border border-warning/40 bg-warning/10 p-3 text-sm">
          {t('CephTab.status.unreadParts', { parts: unread.map((part) => t(`CephTab.${part}.title`)).join(', ') })}
        </p>
      )}

      {/* ── OSDs Table ────────────────────────────────────────────────── */}
      {detailLoading ? (
        <Skeleton className="h-48" />
      ) : osds.length > 0 ? (
        <Card>
          <CardHeader className="pb-2">
            <div className="flex items-center gap-2">
              <HardDrive className="h-4 w-4 text-muted-foreground" />
              <CardTitle className="text-sm">{t('CephTab.osds.title')}</CardTitle>
              <Badge variant="secondary" className="ml-auto">{osds.length}</Badge>
            </div>
          </CardHeader>
          <CardContent className="p-0">
            <div className="max-h-[400px] overflow-y-auto overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('CephTab.osds.columns.id')}</TableHead>
                    <TableHead>{t('CephTab.osds.columns.name')}</TableHead>
                    <TableHead>{t('CephTab.osds.columns.status')}</TableHead>
                    <TableHead>{t('CephTab.osds.columns.in')}</TableHead>
                    <TableHead>{t('CephTab.osds.columns.size')}</TableHead>
                    <TableHead>{t('CephTab.osds.columns.used')}</TableHead>
                    <TableHead>{t('CephTab.osds.columns.available')}</TableHead>
                    <TableHead>{t('CephTab.osds.columns.crushWeight')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {osds.map((osd: any) => {
                    const osdId = osd.id ?? osd.osd;
                    const totalBytes = osd.total_bytes || osd.kb * 1024 || 0;
                    const usedBytes = osd.used_bytes || osd.kb_used * 1024 || 0;
                    const availBytes = osd.avail_bytes || osd.kb_avail * 1024 || totalBytes - usedBytes;
                    return (
                      <TableRow key={osdId}>
                        <TableCell className="font-mono text-xs">{osdId}</TableCell>
                        <TableCell className="text-sm">
                          {osd.name || osd.host || `osd.${osdId}`}
                        </TableCell>
                        <TableCell>
                          {osd.up ? (
                            <Badge className="bg-success text-success-foreground">{t('CephTab.osds.up')}</Badge>
                          ) : (
                            <Badge variant="destructive">{t('CephTab.osds.down')}</Badge>
                          )}
                        </TableCell>
                        <TableCell>
                          {osd.in !== false && osd.in !== 0 ? (
                            <span className="flex items-center gap-1">
                              <CheckCircle className="h-3 w-3 text-success" />
                              <span className="text-xs">{t('CephTab.osds.yes')}</span>
                            </span>
                          ) : (
                            <span className="flex items-center gap-1">
                              <XCircle className="h-3 w-3 text-destructive" />
                              <span className="text-xs">{t('CephTab.osds.no')}</span>
                            </span>
                          )}
                        </TableCell>
                        <TableCell className="text-xs">
                          {totalBytes > 0 ? formatBytes(totalBytes) : '-'}
                        </TableCell>
                        <TableCell className="text-xs">
                          {usedBytes > 0 ? formatBytes(usedBytes) : '-'}
                        </TableCell>
                        <TableCell className="text-xs">
                          {availBytes > 0 ? formatBytes(availBytes) : '-'}
                        </TableCell>
                        <TableCell className="text-xs">{osd.crush_weight ?? '-'}</TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          </CardContent>
        </Card>
      ) : null}

      {/* ── Pools Table ───────────────────────────────────────────────── */}
      {!detailLoading && pools.length > 0 && (
        <Card>
          <CardHeader className="pb-2">
            <div className="flex items-center gap-2">
              <Database className="h-4 w-4 text-muted-foreground" />
              <CardTitle className="text-sm">{t('CephTab.pools.title')}</CardTitle>
              <Badge variant="secondary" className="ml-auto">{pools.length}</Badge>
            </div>
          </CardHeader>
          <CardContent className="p-0">
            <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('CephTab.pools.columns.name')}</TableHead>
                  <TableHead>{t('CephTab.pools.columns.size')}</TableHead>
                  <TableHead>{t('CephTab.pools.columns.pgNum')}</TableHead>
                  <TableHead>{t('CephTab.pools.columns.crushRule')}</TableHead>
                  <TableHead>{t('CephTab.pools.columns.usage')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pools.map((pool: any) => (
                  <TableRow key={pool.pool_name || pool.pool}>
                    <TableCell className="font-medium text-sm">
                      {pool.pool_name || pool.pool}
                    </TableCell>
                    <TableCell className="text-xs">{pool.size || '-'}</TableCell>
                    <TableCell className="text-xs">{pool.pg_num || '-'}</TableCell>
                    <TableCell className="text-xs">{pool.crush_rule_name ?? pool.crush_rule ?? '-'}</TableCell>
                    <TableCell className="text-xs">
                      {pool.bytes_used != null
                        ? `${formatBytes(pool.bytes_used)} (${pool.percent_used != null ? formatDecimal((pool.percent_used * 100), 1) + '%' : '-'})`
                        : '-'}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            </div>
          </CardContent>
        </Card>
      )}

      {/* ── Monitors Table ────────────────────────────────────────────── */}
      {!detailLoading && mons.length > 0 && (
        <Card>
          <CardHeader className="pb-2">
            <div className="flex items-center gap-2">
              <Server className="h-4 w-4 text-muted-foreground" />
              <CardTitle className="text-sm">{t('CephTab.monitors.title')}</CardTitle>
              <Badge variant="secondary" className="ml-auto">{mons.length}</Badge>
            </div>
          </CardHeader>
          <CardContent className="p-0">
            <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('CephTab.monitors.columns.name')}</TableHead>
                  <TableHead>{t('CephTab.monitors.columns.address')}</TableHead>
                  <TableHead>{t('CephTab.monitors.columns.rank')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {mons.map((mon: any) => (
                  <TableRow key={mon.name}>
                    <TableCell className="font-medium text-sm">{mon.name}</TableCell>
                    <TableCell className="font-mono text-xs">
                      {mon.addr || mon.public_addr || '-'}
                    </TableCell>
                    <TableCell className="text-xs">{mon.rank ?? '-'}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
