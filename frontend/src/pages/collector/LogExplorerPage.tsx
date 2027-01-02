// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Log Explorer Page
 *
 * Full-featured log search with time range picker, filter bar,
 * expandable row detail, and CSV export.
 */

import { Fragment, useState, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import {
  Search,
  Filter,
  Download,
  ChevronDown,
  ChevronRight,
  FileText,
  ScrollText,
  Loader2,
  AlertTriangle,
} from 'lucide-react';

import { api } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
import { PageHeader } from '@/components/layout';
import { CapabilityMaturityBadge } from '@/components/ui/capability-maturity-badge';
import { SeverityBadge } from './severity';
import { formatLocale, formatDateTime } from '@/lib/formatLocale';
import { pressable, PRESSABLE_ROW_FOCUS } from '@/lib/pressable';
import { usePageTurn } from '@/hooks/usePageTurn';
import { keepWhilePaging, WAITING_ROWS } from '@/lib/paging';
import { cn } from '@/lib/utils';
import { cutFileName, downloadCsv, escapeCell } from '@/lib/csv';
import { LocalTimeInput } from '@/components/ui/local-time-input';
import { TimeZoneNote } from '@/components/ui/time-zone-note';
import { localDate } from '@/lib/localInput';
import { useToast } from '@/hooks/use-toast';
import { getApiErrorMessage } from '@/lib/api/errors';


// ─────────────────────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────────────────────

interface LogEntry {
  id: string;
  source_type: string;
  source_ip: string;
  device_id: string | null;
  severity: string | null;
  facility: string | null;
  hostname: string | null;
  app_name: string | null;
  message: string;
  enterprise_oid: string | null;
  trap_type: string | null;
  varbinds: Record<string, string> | null;
  timestamp: string;
}

interface LogSearchResult {
  logs: LogEntry[];
  total: number;
  page: number;
  size: number;
  pages: number;
}

interface Filters {
  source_type: string;
  severity: string;
  q: string;
  start_time: string;
  end_time: string;
}


// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

const isoOf = (ms: number | null): string => (ms === null ? '' : new Date(ms).toISOString());
const msOf = (iso: string | undefined): number | null => (iso ? new Date(iso).getTime() : null);

/** One export: pages of the largest size the server allows, up to this many rows. */
const EXPORT_PAGE_SIZE = 500;
const EXPORT_MAX_ROWS = 10_000;

const HOUR_MS = 3_600_000;

// Time range presets. Labels are translated at the render site via labelKey.
const PRESETS = [
  { labelKey: 'last15min', minutes: 15 },
  { labelKey: 'last1hour', minutes: 60 },
  { labelKey: 'last6hours', minutes: 360 },
  { labelKey: 'last24hours', minutes: 1440 },
  { labelKey: 'last7days', minutes: 10080 },
];

function buildPresetRange(minutes: number): { start: string; end: string } {
  const end = new Date();
  const start = new Date(end.getTime() - minutes * 60_000);
  return { start: start.toISOString(), end: end.toISOString() };
}


// ─────────────────────────────────────────────────────────────────────────────
// Detail row
// ─────────────────────────────────────────────────────────────────────────────

function LogDetailRow({ log }: { log: LogEntry }) {
  const { t } = useTranslation('collector');
  return (
    <TableRow className="bg-muted/20">
      <TableCell colSpan={6} className="py-3">
        <div className="grid gap-3 text-sm md:grid-cols-2">
          <div className="space-y-1.5">
            <p><span className="font-medium">{t('LogExplorerPage.detail.sourceIp')}</span> <span className="font-mono">{log.source_ip}</span></p>
            {log.device_id && (
              <p><span className="font-medium">{t('LogExplorerPage.detail.deviceId')}</span> <span className="font-mono text-xs">{log.device_id}</span></p>
            )}
            {log.hostname && (
              <p><span className="font-medium">{t('LogExplorerPage.detail.hostname')}</span> {log.hostname}</p>
            )}
            {log.app_name && (
              <p><span className="font-medium">{t('LogExplorerPage.detail.app')}</span> {log.app_name}</p>
            )}
            {log.facility && (
              <p><span className="font-medium">{t('LogExplorerPage.detail.facility')}</span> {log.facility}</p>
            )}
          </div>
          {log.source_type === 'snmp_trap' ? (
            <div className="space-y-1.5">
              {log.message && (
                <div>
                  <p className="font-medium mb-1">{t('LogExplorerPage.detail.fullMessage')}</p>
                  <div className="rounded border bg-background p-2 font-mono text-xs whitespace-pre-wrap wrap-anywhere">
                    {log.message}
                  </div>
                </div>
              )}
              {log.enterprise_oid && (
                <p><span className="font-medium">{t('LogExplorerPage.detail.enterpriseOid')}</span> <span className="font-mono text-xs">{log.enterprise_oid}</span></p>
              )}
              {log.trap_type && (
                <p><span className="font-medium">{t('LogExplorerPage.detail.trapType')}</span> {log.trap_type}</p>
              )}
              {log.varbinds && Object.keys(log.varbinds).length > 0 && (
                <div>
                  <p className="font-medium mb-1">{t('LogExplorerPage.detail.varbinds')}</p>
                  <div className="rounded border bg-background p-2 font-mono text-xs space-y-0.5">
                    {Object.entries(log.varbinds).map(([oid, val]) => (
                      <div key={oid} className="flex gap-2">
                        <span className="min-w-0 wrap-anywhere text-muted-foreground">{oid}</span>
                        <span>=</span>
                        <span className="min-w-0 wrap-anywhere">{val}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div>
              <p className="font-medium mb-1">{t('LogExplorerPage.detail.fullMessage')}</p>
              <div className="rounded border bg-background p-2 font-mono text-xs whitespace-pre-wrap wrap-anywhere">
                {log.message}
              </div>
            </div>
          )}
        </div>
      </TableCell>
    </TableRow>
  );
}


// ─────────────────────────────────────────────────────────────────────────────
// Main page
// ─────────────────────────────────────────────────────────────────────────────

export default function LogExplorerPage() {
  const { t } = useTranslation('collector');
  const { toast } = useToast();
  const [exporting, setExporting] = useState(false);
  const [filters, setFilters] = useState<Filters>({
    source_type: '',
    severity: '',
    q: '',
    ...buildPresetRange(60), // default: last 1 hour
    start_time: buildPresetRange(60).start,
    end_time: buildPresetRange(60).end,
  });
  // Not remembered for Back and reload: the filters it pages through are not either.
  const [page, setPage] = useState(1);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [pendingQ, setPendingQ] = useState('');

  const search = (f: Filters, pageNo: number, size: number): Promise<LogSearchResult> =>
    api
      .get('/collector/logs', {
        params: {
          source_type: f.source_type || undefined,
          severity: f.severity || undefined,
          q: f.q || undefined,
          start_time: f.start_time || undefined,
          end_time: f.end_time || undefined,
          page: pageNo,
          size,
        },
      })
      .then((r) => r.data);

  const { data, isLoading, isError, error, isFetching, refetch, isPlaceholderData: waiting } = useQuery<LogSearchResult>({
    queryKey: ['collector-logs', filters, page],
    placeholderData: keepWhilePaging(['collector-logs', filters, page], 2),
    queryFn: () => search(filters, page, 50),
  });
  const [shownPage, list] = usePageTurn(page, waiting);

  const applyPreset = useCallback((minutes: number) => {
    const { start, end } = buildPresetRange(minutes);
    setFilters((f) => ({ ...f, start_time: start, end_time: end }));
    setPage(1);
  }, []);

  const handleSearch = () => {
    setFilters((f) => ({ ...f, q: pendingQ }));
    setPage(1);
  };

  const handleExport = async () => {
    const rows: string[][] = [
      [
        t('LogExplorerPage.table.timestamp'),
        t('LogExplorerPage.table.type'),
        t('LogExplorerPage.table.severity'),
        t('LogExplorerPage.table.sourceIp'),
        t('LogExplorerPage.detail.hostnameLabel'),
        t('LogExplorerPage.table.message'),
      ],
    ];
    setExporting(true);
    try {
      // Every result of the filter, page by page. The end is fixed first, so new rows do not move the pages.
      const range = { ...filters, end_time: filters.end_time || new Date().toISOString() };
      let total = 0;
      for (let pageNo = 1; pageNo <= EXPORT_MAX_ROWS / EXPORT_PAGE_SIZE; pageNo += 1) {
        const result = await search(range, pageNo, EXPORT_PAGE_SIZE);
        total = result.total;
        for (const log of result.logs) {
          rows.push([
            log.timestamp,
            log.source_type,
            log.severity ?? '',
            log.source_ip,
            log.hostname ?? '',
            log.message,
          ]);
        }
        if (result.logs.length < EXPORT_PAGE_SIZE) break;
      }
      const csv = rows.map((r) => r.map(escapeCell).join(',')).join('\n');
      const exported = rows.length - 1;
      downloadCsv(cutFileName(`collector-logs-${localDate()}`, exported, total), csv);
      if (total > exported) {
        toast({
          title: t('LogExplorerPage.export.cutTitle'),
          description: t('LogExplorerPage.export.cut', {
            shown: exported.toLocaleString(formatLocale()),
            total: total.toLocaleString(formatLocale()),
          }),
        });
      }
    } catch (err) {
      toast({ title: t('LogExplorerPage.export.failed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <PageHeader
        icon={ScrollText}
        title={t('LogExplorerPage.header.title')}
        titleBadge={<CapabilityMaturityBadge capabilityId="collector" />}
        description={t('LogExplorerPage.header.description')}
      />

      {isError && (
        <Card role="alert" className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('LogExplorerPage.errors.loadFailed')}</span>
          </CardContent>
        </Card>
      )}

      {/* Filters */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            <Filter className="h-4 w-4" />
            {t('LogExplorerPage.filters.title')}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {/* Time presets */}
          <div className="flex flex-wrap gap-2">
            {PRESETS.map((p) => (
              <Button
                key={p.minutes}
                variant="outline"
                size="sm"
                onClick={() => applyPreset(p.minutes)}
                className="text-xs"
              >
                {t(`LogExplorerPage.presets.${p.labelKey}`)}
              </Button>
            ))}
          </div>

          {/* Custom time range */}
          <div className="grid gap-3 md:grid-cols-2">
            <div className="space-y-1">
              <Label className="text-xs">{t('LogExplorerPage.filters.startTime')}</Label>
              <LocalTimeInput aria-label={t('LogExplorerPage.filters.startTime')}
                value={msOf(filters.start_time)}
                onChange={(ms) => {
                  setFilters((f) => ({
                    ...f,
                    start_time: isoOf(ms),
                  }));
                  setPage(1);
                }}
                // Without a start the server searches one hour, so an emptied field shows that hour again. On blur:
                // the field also reads as empty while part of a date is being typed.
                onBlur={() => {
                  if (filters.start_time) return;
                  const end = filters.end_time ? new Date(filters.end_time).getTime() : Date.now();
                  setFilters((f) => ({ ...f, start_time: new Date(end - HOUR_MS).toISOString() }));
                }}
              />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">{t('LogExplorerPage.filters.endTime')}</Label>
              <LocalTimeInput aria-label={t('LogExplorerPage.filters.endTime')}
                value={msOf(filters.end_time)}
                onChange={(ms) => {
                  setFilters((f) => ({
                    ...f,
                    end_time: isoOf(ms),
                  }));
                  setPage(1);
                }}
              />
            </div>
            <TimeZoneNote className="md:col-span-2" />
          </div>

          {/* Search + type + severity */}
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <div className="flex gap-2 sm:col-span-2">
              <Input aria-label={t('LogExplorerPage.filters.searchPlaceholder')}
                placeholder={t('LogExplorerPage.filters.searchPlaceholder')}
                value={pendingQ}
                onChange={(e) => setPendingQ(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
              />
              <Button aria-label={t('common:search')} onClick={handleSearch} size="icon" variant="outline">
                <Search className="h-4 w-4" />
              </Button>
            </div>
            <Select
              value={filters.source_type || 'all'}
              onValueChange={(v) => {
                setFilters((f) => ({ ...f, source_type: v === 'all' ? '' : v }));
                setPage(1);
              }}
            >
              <SelectTrigger aria-label={t('common:filterLabels.type')}>
                <SelectValue placeholder={t('LogExplorerPage.filters.allTypes')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('LogExplorerPage.filters.allTypes')}</SelectItem>
                <SelectItem value="syslog">{t('LogExplorerPage.filters.typeSyslog')}</SelectItem>
                <SelectItem value="snmp_trap">{t('LogExplorerPage.filters.typeSnmpTrap')}</SelectItem>
              </SelectContent>
            </Select>
            <Select
              value={filters.severity || 'all'}
              onValueChange={(v) => {
                setFilters((f) => ({ ...f, severity: v === 'all' ? '' : v }));
                setPage(1);
              }}
            >
              <SelectTrigger aria-label={t('common:filterLabels.severity')}>
                <SelectValue placeholder={t('LogExplorerPage.filters.allSeverities')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('LogExplorerPage.filters.allSeverities')}</SelectItem>
                {['emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'info', 'debug'].map(
                  (s) => (
                    <SelectItem key={s} value={s}>
                      {t(`LogExplorerPage.severity.${s}`)}
                    </SelectItem>
                  )
                )}
              </SelectContent>
            </Select>
          </div>
        </CardContent>
      </Card>

      {/* Results */}
      <Card ref={list}>
        <CardHeader className="pb-2">
          <div className="flex items-center justify-between">
            <CardTitle className="text-sm">
              {data
                ? t('LogExplorerPage.results.count', { count: data.total, total: data.total.toLocaleString(formatLocale()) })
                : t('LogExplorerPage.results.title')}
              {isFetching && !isLoading && (
                <Loader2 className="ml-2 inline h-3.5 w-3.5 animate-spin" />
              )}
            </CardTitle>
            <Button variant="outline" size="sm" onClick={() => void handleExport()} disabled={exporting || !data?.logs.length}>
              {exporting ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Download className="mr-2 h-4 w-4" />}
              {t('LogExplorerPage.actions.exportCsv')}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="p-0">
          {isLoading ? (
            <div className="space-y-2 p-4">
              {Array.from({ length: 8 }).map((_, i) => (
                <div key={i} className="flex items-center gap-4">
                  <Skeleton className="h-4 w-4" />
                  <Skeleton className="h-4 w-40" />
                  <Skeleton className="h-4 w-16" />
                  <Skeleton className="h-4 w-20" />
                  <Skeleton className="h-4 w-32" />
                  <Skeleton className="h-4 flex-1" />
                </div>
              ))}
            </div>
          ) : isError && !data?.logs.length ? (
            <ErrorState error={error} onRetry={() => void refetch()} variant="compact" />
          ) : data && data.logs.length > 0 ? (
            <>
              <Table className={cn(waiting && WAITING_ROWS)} aria-busy={waiting || undefined}>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-8" aria-label={t('common:details')} />
                    <TableHead className="w-40">{t('LogExplorerPage.table.timestamp')}</TableHead>
                    <TableHead className="w-20">{t('LogExplorerPage.table.type')}</TableHead>
                    <TableHead className="w-28">{t('LogExplorerPage.table.severity')}</TableHead>
                    <TableHead className="w-32">{t('LogExplorerPage.table.sourceIp')}</TableHead>
                    <TableHead>{t('LogExplorerPage.table.message')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data.logs.map((log) => (
                    <Fragment key={log.id}>
                      <TableRow
                        className={cn('cursor-pointer hover:bg-muted/50', PRESSABLE_ROW_FOCUS)}
                        onClick={() =>
                          setExpandedId(expandedId === log.id ? null : log.id)
                        }
                        {...pressable(() => setExpandedId(expandedId === log.id ? null : log.id), { role: null, label: log.message })}
                        aria-expanded={expandedId === log.id}
                      >
                        <TableCell className="w-8 py-2">
                          {expandedId === log.id ? (
                            <ChevronDown className="h-4 w-4 text-muted-foreground" />
                          ) : (
                            <ChevronRight className="h-4 w-4 text-muted-foreground" />
                          )}
                        </TableCell>
                        <TableCell className="min-w-32 font-mono text-xs text-muted-foreground">
                          {formatDateTime(new Date(log.timestamp))}
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className="text-xs">
                            {log.source_type === 'snmp_trap'
                              ? t('LogExplorerPage.table.typeSnmpShort')
                              : t('LogExplorerPage.table.typeSyslogShort')}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <SeverityBadge severity={log.severity} />
                        </TableCell>
                        <TableCell className="font-mono text-xs">{log.source_ip}</TableCell>
                        <TableCell className="min-w-60 max-w-0 truncate text-sm">
                          {log.hostname && (
                            <span className="mr-2 font-medium">{log.hostname}</span>
                          )}
                          <span className="text-muted-foreground">{log.message}</span>
                        </TableCell>
                      </TableRow>
                      {expandedId === log.id && <LogDetailRow log={log} />}
                    </Fragment>
                  ))}
                </TableBody>
              </Table>

              {/* Pagination */}
              {data.pages > 1 && (
                <div className="flex items-center justify-between border-t px-4 py-3">
                  <p className="text-xs text-muted-foreground">
                    {t('LogExplorerPage.pagination.pageOf', { page: data.page, pages: data.pages })}
                  </p>
                  <div className="flex gap-2">
                    <Button turnsPage
                      variant="outline"
                      size="sm"
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                      disabled={shownPage === 1}
                      busy={waiting}
                    >
                      {t('LogExplorerPage.pagination.previous')}
                    </Button>
                    <Button turnsPage
                      variant="outline"
                      size="sm"
                      onClick={() => setPage((p) => Math.min(data.pages, p + 1))}
                      disabled={shownPage === data.pages}
                      busy={waiting}
                    >
                      {t('LogExplorerPage.pagination.next')}
                    </Button>
                  </div>
                </div>
              )}
            </>
          ) : (
            <EmptyState
              icon={FileText}
              title={t('LogExplorerPage.empty.title')}
              description={t('LogExplorerPage.empty.description')}
              variant="compact"
            />
          )}
        </CardContent>
      </Card>
    </div>
  );
}
