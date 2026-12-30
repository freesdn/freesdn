// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Call History / CDR Page
 *
 * Call detail records with date/direction/status filters,
 * stats cards, searchable table.
 */

import { useState, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import {
  PhoneCall, PhoneIncoming, PhoneOutgoing, PhoneMissed,
  Clock, AlertTriangle, Info,
} from 'lucide-react';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Card, CardContent } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import { voipApi } from '@/lib/api';
import { PageHeader } from '@/components/layout';
import { CallDirectionBadge, CallStatusBadge, formatDuration } from './components';
import type { CallLog } from './types';
import { formatDateTime } from '@/lib/formatLocale';
import { SearchBar } from '@/components/ui/search-bar';
import { useRememberedState } from '@/hooks/useRememberedState';
import { NoResultsState } from '@/components/ui/empty-state';

import { pollUntilFinal } from '@/lib/api/liveRead';
import { callImportGaps } from './callImports';
import { joinLabels } from './pbxSyncGaps';
import { pbxListQuery } from './voipQueries';

// The list endpoint is asked for at most this many rows; the counts below are
// computed from what came back, so they must say when they hit the cap.
const CALL_LOG_LIMIT = 500;

export default function CallLogsPage() {
  const { t } = useTranslation('voip');
  const [filterDirection, setFilterDirection] = useRememberedState<string>('filterDirection', 'all');
  const [filterStatus, setFilterStatus] = useRememberedState<string>('filterStatus', 'all');
  const [search, setSearch] = useState('');

  // Site context
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // ── Query ──

  const { data: logsRes, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['voip-call-logs', filterDirection, filterStatus, { siteId: selectedSiteId }],
    queryFn: () => voipApi.getCallLogs({
      limit: CALL_LOG_LIMIT,
      direction: filterDirection !== 'all' ? filterDirection : undefined,
      call_status: filterStatus !== 'all' ? filterStatus : undefined,
      ...(selectedSiteId ? { site_id: selectedSiteId } : {}),
    }),
    refetchInterval: pollUntilFinal(30_000),
  });

  // What the imports left out. Without it a PBX that gives no call records looks like one that nobody called.
  const pbxQuery = useQuery(pbxListQuery(selectedSiteId));
  const gaps = useMemo(() => callImportGaps(pbxQuery.data?.data.items), [pbxQuery.data]);
  const failedNotes = [
    ...gaps.failed.map(({ name, reason, through }) =>
      through ? t('CallLogsPage.importFailedThrough', { name, day: through, reason }) : t('CallLogsPage.importFailed', { name, reason })),
    ...gaps.partial.map(({ name, days }) => t('CallLogsPage.importPartial', { name, days: joinLabels(days) })),
  ];

  const allLogs: CallLog[] = useMemo(() => {
    const body = logsRes?.data;
    if (Array.isArray(body?.items)) return body.items;
    return Array.isArray(body) ? body : [];
  }, [logsRes?.data]);
  const capped = allLogs.length >= CALL_LOG_LIMIT;

  const logs = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return allLogs;
    return allLogs.filter((l) =>
      (l.caller_number || l.caller)?.toLowerCase().includes(q) ||
      (l.callee_number || l.callee)?.toLowerCase().includes(q) ||
      l.caller_name?.toLowerCase().includes(q) ||
      l.callee_name?.toLowerCase().includes(q)
    );
  }, [allLogs, search]);

  // ── Stats ──

  const totalCalls = allLogs.length;
  const inboundCalls = allLogs.filter((l) => l.direction === 'inbound').length;
  const outboundCalls = allLogs.filter((l) => l.direction === 'outbound').length;
  const missedCalls = allLogs.filter((l) => l.status === 'missed' || l.status === 'no_answer').length;
  const avgDuration = totalCalls > 0
    ? Math.round(allLogs.reduce((s, l) => s + (l.duration_seconds ?? l.duration ?? 0), 0) / totalCalls)
    : 0;

  // No answer: "-", not 0 calls.
  const unknown = isError && !logsRes;
  const shown = (value: number | string) => (unknown ? '-' : value);

  // ── Columns ──

  const columns: DataTableColumn<CallLog>[] = [
    {
      id: 'direction',
      header: t('CallLogsPage.columns.direction'),
      accessorFn: (row) => row.direction ?? '',
      cell: (row) => <CallDirectionBadge direction={row.direction} />,
    },
    {
      id: 'caller',
      header: t('CallLogsPage.columns.caller'),
      accessorFn: (row) => row.caller_name || row.caller_number || row.caller || '',
      cell: (row) => {
        const caller = row.caller_number || row.caller;
        return (
          <div>
            <p className="text-sm font-medium">{row.caller_name || caller || '-'}</p>
            {row.caller_name && caller && (
              <p className="text-xs text-muted-foreground font-mono">{caller}</p>
            )}
          </div>
        );
      },
    },
    {
      id: 'callee',
      header: t('CallLogsPage.columns.destination'),
      accessorFn: (row) => row.callee_name || row.callee_number || row.callee || '',
      cell: (row) => {
        const callee = row.callee_number || row.callee;
        return (
          <div>
            <p className="text-sm font-medium">{row.callee_name || callee || '-'}</p>
            {row.callee_name && callee && (
              <p className="text-xs text-muted-foreground font-mono">{callee}</p>
            )}
          </div>
        );
      },
    },
    {
      id: 'status',
      header: t('CallLogsPage.columns.status'),
      accessorFn: (row) => row.status ?? '',
      cell: (row) => <CallStatusBadge status={row.status} />,
    },
    {
      id: 'duration',
      header: t('CallLogsPage.columns.duration'),
      accessorFn: (row) => row.duration_seconds ?? row.duration ?? 0,
      cell: (row) => <span className="text-sm font-mono">{formatDuration(row.duration_seconds ?? row.duration ?? 0)}</span>,
    },
    {
      id: 'started_at',
      header: t('CallLogsPage.columns.dateTime'),
      accessorFn: (row) => {
        const ts = row.start_time || row.started_at;
        const ms = ts ? new Date(ts).getTime() : NaN;
        return Number.isFinite(ms) ? ms : 0;
      },
      cell: (row) => {
        const ts = row.start_time || row.started_at;
        if (!ts) return <span className="text-muted-foreground">-</span>;
        const d = new Date(ts);
        return (
          <div className="text-xs">
            <p>{formatDateTime(d, 'date')}</p>
            <p className="text-muted-foreground">{formatDateTime(d, 'time')}</p>
          </div>
        );
      },
    },
    {
      id: 'pbx',
      header: t('CallLogsPage.columns.pbx'),
      accessorFn: (row) => row.pbx_system_name ?? '',
      cell: (row) => <span className="text-xs text-muted-foreground">{row.pbx_system_name || '-'}</span>,
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        icon={PhoneCall}
        title={t('CallLogsPage.title')}
        subtitle={
          capped
            ? t('CallLogsPage.subtitleCapped', { count: totalCalls })
            : t('CallLogsPage.subtitle', { count: isLoading || unknown ? ('-' as unknown as number) : totalCalls })
        }
        onRefresh={() => { void refetch(); void pbxQuery.refetch(); }}
        refreshing={isLoading}
      />

      {isError && (
        <Card role="alert" className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('CallLogsPage.error.loadFailed')}</span>
          </CardContent>
        </Card>
      )}

      {(failedNotes.length > 0 || gaps.none.length > 0) && (
        <Card>
          <CardContent noOffset className="space-y-2 p-4 text-sm">
            {failedNotes.map((note) => (
              <p key={note} role="note" className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden />
                <span className="min-w-0 break-words">{note}</span>
              </p>
            ))}
            {gaps.none.length > 0 && (
              <p role="note" className="flex items-start gap-2 text-muted-foreground">
                <Info className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
                <span className="min-w-0 break-words">{t('CallLogsPage.importNone', { names: joinLabels(gaps.none) })}</span>
              </p>
            )}
          </CardContent>
        </Card>
      )}

      {/* Stats */}
      <StatsGrid
        columns={5}
        isLoading={isLoading}
        stats={[
          { title: t('CallLogsPage.stats.totalCalls'), value: shown(capped ? `${totalCalls}+` : totalCalls), icon: PhoneCall, variant: 'primary' },
          { title: t('CallLogsPage.stats.inbound'), value: shown(inboundCalls), icon: PhoneIncoming, variant: 'info' },
          { title: t('CallLogsPage.stats.outbound'), value: shown(outboundCalls), icon: PhoneOutgoing, variant: 'success' },
          { title: t('CallLogsPage.stats.missed'), value: shown(missedCalls), icon: PhoneMissed, variant: missedCalls > 0 ? 'destructive' : 'default' },
          { title: t('CallLogsPage.stats.avgDuration'), value: shown(formatDuration(avgDuration)), icon: Clock, variant: 'default' },
        ]}
      />

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3">
        <SearchBar
          value={search}
          onChange={setSearch}
          placeholder={t('CallLogsPage.filters.searchPlaceholder')}
          resultCount={logs.length}
          className="w-full sm:w-64 sm:flex-none"
        />
        <Select value={filterDirection} onValueChange={setFilterDirection}>
          <SelectTrigger aria-label={t('common:filterLabels.direction')} className="w-full sm:w-auto sm:min-w-[144px] sm:max-w-[280px]"><SelectValue placeholder={t('CallLogsPage.filters.directionPlaceholder')} /></SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('CallLogsPage.filters.allDirections')}</SelectItem>
            <SelectItem value="inbound">{t('CallLogsPage.filters.inbound')}</SelectItem>
            <SelectItem value="outbound">{t('CallLogsPage.filters.outbound')}</SelectItem>
            <SelectItem value="internal">{t('CallLogsPage.filters.internal')}</SelectItem>
          </SelectContent>
        </Select>
        <Select value={filterStatus} onValueChange={setFilterStatus}>
          <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-full sm:w-auto sm:min-w-[144px] sm:max-w-[280px]"><SelectValue placeholder={t('CallLogsPage.filters.statusPlaceholder')} /></SelectTrigger>
          <SelectContent>
            {/* Values MUST match the vocabulary the CDR normalizer stores
                (service._normalize_and_store_cdr): an answered call is stored
                as "completed", and "no_answer"/"busy"/"failed" are the only
                other live values. The dropdown previously sent "answered" and
                "missed", which never matched any row → always-empty results. */}
            <SelectItem value="all">{t('CallLogsPage.filters.allStatus')}</SelectItem>
            <SelectItem value="completed">{t('CallLogsPage.filters.answered')}</SelectItem>
            <SelectItem value="no_answer">{t('CallLogsPage.filters.noAnswer')}</SelectItem>
            <SelectItem value="busy">{t('CallLogsPage.filters.busy')}</SelectItem>
            <SelectItem value="failed">{t('CallLogsPage.filters.failed')}</SelectItem>
          </SelectContent>
        </Select>
      </div>

      {/* Table */}
      <DataTable
        data={logs} searchQuery={search}
        columns={columns}
        isLoading={isLoading}
        error={isError ? error : undefined}
        onRetry={() => void refetch()}
        itemName={t('CallLogsPage.itemName')}
        // The page has its own caller/destination search above; the table's
        // built-in box searched the same rows a second time, so two search
        // fields sat on top of each other.
        searchable={false}
        paginated
        defaultPageSize={25}
        emptyState={
          search || filterDirection !== 'all' || filterStatus !== 'all' ? (
            <NoResultsState
              searchQuery={search || undefined}
              onClear={() => { setSearch(''); setFilterDirection('all'); setFilterStatus('all'); }}
            />
          ) : (
          <div className="flex flex-col items-center gap-3 py-12">
            <PhoneCall className="h-12 w-12 text-muted-foreground/30" />
            <p className="text-muted-foreground">{t('CallLogsPage.empty.noRecords')}</p>
          </div>
          )
        }
      />
    </div>
  );
}
