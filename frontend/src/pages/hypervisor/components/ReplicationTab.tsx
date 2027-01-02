// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Hypervisor Module - Replication Tab
 * Shows cluster replication jobs with expandable log view.
 */
import React, { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import { Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { ArrowRightLeft, ChevronDown, ChevronRight } from 'lucide-react';
import { hypervisorApi } from '@/lib/api';
import { formatTimestamp } from './helpers';
import { pressable, PRESSABLE_ROW_FOCUS } from '@/lib/pressable';
import { cn } from '@/lib/utils';
import { formatMeasure } from '@/lib/number';
import { getApiErrorMessage } from '@/lib/api/errors';

interface ReplicationTabProps {
  controllerId: string;
}

interface ReplicationJob {
  id?: string;
  type?: string;
  source?: string;
  target?: string;
  guest?: number;
  schedule?: string;
  rate?: number | null;
  disable?: boolean | null;
  comment?: string | null;
  last_sync?: number | string | null;
  last_try?: number | string | null;
  next_sync?: number | string | null;
  duration?: number | null;
  fail_count?: number | null;
  error?: string | null;
}

interface ReplicationLogEntry {
  t?: string;
  n?: number;
}

/** Proxmox answers 0 for a job that has not synced yet; null is a state that was not read. */
const isNever = (lastSync: ReplicationJob['last_sync']) => lastSync === 0 || lastSync === '0';

function statusBadge(job: ReplicationJob, t: (key: string) => string) {
  if (job.disable) return <Badge variant="secondary">{t('ReplicationTab.status.disabled')}</Badge>;
  if (job.error) return <Badge variant="destructive">{t('ReplicationTab.status.error')}</Badge>;
  if (job.fail_count && job.fail_count > 0) return <Badge className="bg-warning text-warning-foreground">{t('ReplicationTab.status.degraded')}</Badge>;
  // The cluster's job list is configuration. The state comes from the node the guest runs on: null when that node could
  // not be read, and without a fail count nothing says that the last run went well.
  if (job.fail_count == null) return <Badge variant="secondary" title={t('ReplicationTab.status.unknownHint')}>{t('ReplicationTab.status.unknown')}</Badge>;
  if (isNever(job.last_sync)) return <Badge variant="secondary">{t('ReplicationTab.status.notRunYet')}</Badge>;
  return <Badge className="bg-success text-success-foreground">{t('ReplicationTab.status.ok')}</Badge>;
}

function ExpandableLog({ controllerId, replicationId }: { controllerId: string; replicationId: string }) {
  const { t } = useTranslation('hypervisor');
  const { data: logResp, isLoading, error, refetch } = useQuery({
    queryKey: ['hypervisor', 'replication', 'log', controllerId, replicationId],
    queryFn: () => hypervisorApi.getReplicationLog(controllerId, replicationId),
    enabled: !!controllerId && !!replicationId,
  });
  const entries: ReplicationLogEntry[] = (logResp?.data as ReplicationLogEntry[] | undefined) || [];

  if (isLoading) return <Skeleton className="h-16 m-2" />;
  if (error) return <ErrorState variant="compact" className="m-2" error={error} onRetry={() => void refetch()} />;

  return (
    <div className="bg-muted/50 rounded p-3 m-2 max-h-48 overflow-y-auto">
      {entries.length === 0 ? (
        <p className="text-xs text-muted-foreground">{t('ReplicationTab.log.empty')}</p>
      ) : (
        <pre className="text-xs font-mono whitespace-pre-wrap">
          {entries.map((e, i) => (
            <div key={i}>{e.t || JSON.stringify(e)}</div>
          ))}
        </pre>
      )}
    </div>
  );
}

export function ReplicationTab({ controllerId }: ReplicationTabProps) {
  const { t } = useTranslation('hypervisor');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const { data: replResp, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['hypervisor', 'replication', controllerId],
    queryFn: () => hypervisorApi.getClusterReplication(controllerId),
    enabled: !!controllerId,
  });
  const jobs: ReplicationJob[] = (replResp?.data as ReplicationJob[] | undefined) || [];

  if (isLoading) {
    return <Skeleton className="h-64" />;
  }

  if (isError) {
    return <ErrorState message={getApiErrorMessage(error, t('ReplicationTab.error.fetch'))} onRetry={() => void refetch()} />;
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="pb-2">
          <div className="flex items-center gap-2">
            <ArrowRightLeft className="h-4 w-4 text-muted-foreground" />
            <CardTitle className="text-sm">{t('ReplicationTab.title')}</CardTitle>
            <Badge variant="secondary" className="ml-auto">{jobs.length === 1 ? t('ReplicationTab.jobCount.one', { count: jobs.length }) : t('ReplicationTab.jobCount.other', { count: jobs.length })}</Badge>
          </div>
        </CardHeader>
        <CardContent className="p-0">
          {jobs.length === 0 ? (
            <div className="py-4">
              <EmptyState icon={ArrowRightLeft} title={t('ReplicationTab.empty.title')} description={t('ReplicationTab.empty.description')} />
            </div>
          ) : (
            <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-8" aria-label={t('common:details')} />
                  <TableHead>{t('ReplicationTab.columns.id')}</TableHead>
                  <TableHead>{t('ReplicationTab.columns.type')}</TableHead>
                  <TableHead>{t('ReplicationTab.columns.source')}</TableHead>
                  <TableHead>{t('ReplicationTab.columns.target')}</TableHead>
                  <TableHead>{t('ReplicationTab.columns.guest')}</TableHead>
                  <TableHead>{t('ReplicationTab.columns.schedule')}</TableHead>
                  <TableHead>{t('ReplicationTab.columns.rate')}</TableHead>
                  <TableHead>{t('ReplicationTab.columns.status')}</TableHead>
                  <TableHead>{t('ReplicationTab.columns.lastSync')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {jobs.map((j) => {
                  const id = j.id || '';
                  const isExpanded = expandedId === id;
                  return (
                    <React.Fragment key={id}>
                      <TableRow
                        className={cn('cursor-pointer hover:bg-muted/50', PRESSABLE_ROW_FOCUS)}
                        onClick={() => setExpandedId(isExpanded ? null : id)} {...pressable(() => setExpandedId(isExpanded ? null : id), { role: null, label: id, expanded: isExpanded })}
                      >
                        <TableCell>
                          {isExpanded
                            ? <ChevronDown className="h-4 w-4" />
                            : <ChevronRight className="h-4 w-4" />}
                        </TableCell>
                        <TableCell className="font-mono text-xs">{id}</TableCell>
                        <TableCell><Badge variant="outline">{j.type || '-'}</Badge></TableCell>
                        <TableCell className="text-sm">{j.source || '-'}</TableCell>
                        <TableCell className="text-sm">{j.target || '-'}</TableCell>
                        <TableCell className="text-sm">{j.guest ?? '-'}</TableCell>
                        <TableCell className="font-mono text-xs">{j.schedule || '-'}</TableCell>
                        <TableCell className="text-sm">{formatMeasure(j.rate, 'MB/s')}</TableCell>
                        <TableCell>{statusBadge(j, t)}</TableCell>
                        <TableCell className="text-sm">{isNever(j.last_sync) ? t('ReplicationTab.neverSynced') : formatTimestamp(j.last_sync)}</TableCell>
                      </TableRow>
                      {isExpanded && (
                        <TableRow key={`${id}-log`}>
                          <TableCell colSpan={10} className="p-0">
                            <ExpandableLog controllerId={controllerId} replicationId={id} />
                          </TableCell>
                        </TableRow>
                      )}
                    </React.Fragment>
                  );
                })}
              </TableBody>
            </Table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
