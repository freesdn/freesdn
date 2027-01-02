/* eslint-disable @typescript-eslint/no-explicit-any */
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { actionNames } from './auditActionNames';
import { auditActionText, resourceTypeText, securityEventText, statusText } from '@/lib/statusText';
import { useQuery } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import { motion } from 'framer-motion';
import {
  Shield,
  AlertTriangle,
  Clock,
  RefreshCw,
  Download,
  CheckCircle,
  ChevronLeft,
  ChevronRight,
  XCircle,
  AlertCircle,
  Info,
  User,
  Globe,
  Key,
  Lock,
  Unlock,
  LogIn,
  LogOut,
  Plus,
  UserPlus,
  Settings,
  X,
} from 'lucide-react';
import { PageHeader, PageTabs, type PageTab } from '@/components/layout';
import { CapabilityMaturityBadge } from '@/components/ui/capability-maturity-badge';
import { Card, CardContent } from '@/components/ui/card';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { SearchBar } from '@/components/ui/search-bar';
import { Skeleton } from '@/components/ui/skeleton';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { ScrollArea } from '@/components/ui/scroll-area';
import { api, getApiErrorMessage } from '@/lib/api';
import { withJsonErrorBody } from '@/lib/api/errors';
import { cutFileName, saveServerCsv } from '@/lib/csv';
import { fileNameTime } from '@/lib/saveFile';
import { EmptyState, ErrorState, SearchEmptyState } from '@/components/ui/empty-state';
import { useToast } from '@/hooks/use-toast';
import { isValid } from 'date-fns';
import { relativeTime } from '@/lib/relativeTime';
import { formatDateTime } from '@/lib/formatLocale';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useFirstPageOf, useStepBack } from '@/hooks/useStepBack';
import { usePageTurn } from '@/hooks/usePageTurn';
import { keepWhilePaging, WAITING_ROWS } from '@/lib/paging';
import { cn } from '@/lib/utils';

// date-fns throws a RangeError on an invalid Date, which takes the whole page
// down with the route error boundary. A missing or malformed timestamp on one
// row should only blank that row's time.
function relativeTimeLabel(value: string | null | undefined): string {
  return relativeTime(value, { style: 'long' }) ?? '-';
}
function absoluteTime(value: string | null | undefined): string {
  const d = value ? new Date(value) : null;
  return d && isValid(d) ? formatDateTime(d, 'dateTime') : '-';
}

interface SecurityEvent {
  id: string;
  timestamp: string;
  event_type: string;
  severity?: string;
  user_id?: string;
  user_email?: string;
  ip_address?: string;
  details?: Record<string, any>;
  risk_score?: number;
  success?: boolean;
}

interface AuditLog {
  id: string;
  timestamp: string;
  actor_type: string;
  actor_id?: string;
  actor_name?: string;
  ip_address?: string;
  action: string;
  resource_type: string;
  resource_id?: string;
  resource_name?: string;
  changes?: Record<string, any>;
  status: string;
}

// API functions
const securityApi = {
  getEvents: (params?: any) => api.get('/audit/security-events', { params }),
};

const auditApi = {
  // `actions` repeats its name (actions=create&actions=user.create), the form the server reads.
  getLogs: (params?: any) => api.get('/audit/logs', { params, paramsSerializer: { indexes: null } }),
};

const PER_PAGE = 50;

/** Previous and next under a list the server answers 50 rows at a time. */
function ListPages({ page, total, waiting, onPage }: { page: number; total: number; waiting: boolean; onPage: (page: number) => void }) {
  const { t } = useTranslation('common');
  const pages = Math.ceil(total / PER_PAGE);
  if (pages <= 1) return null;
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/50 px-4 py-3 text-sm text-muted-foreground">
      <span>{t('pagination.showing', { from: (page - 1) * PER_PAGE + 1, to: Math.min(page * PER_PAGE, total), total })}</span>
      <div className="flex items-center gap-2">
        <span className="whitespace-nowrap">{t('DataTable.pagination.pageOf', { current: page, total: pages })}</span>
        <Button turnsPage
          variant="ghost"
          size="icon"
          className="h-8 w-8"
          onClick={() => onPage(page - 1)}
          disabled={page <= 1}
          busy={waiting}
          aria-label={t('DataTable.pagination.previousPage')}
        >
          <ChevronLeft className="h-4 w-4" />
        </Button>
        <Button turnsPage
          variant="ghost"
          size="icon"
          className="h-8 w-8"
          onClick={() => onPage(page + 1)}
          disabled={page >= pages}
          busy={waiting}
          aria-label={t('DataTable.pagination.nextPage')}
        >
          <ChevronRight className="h-4 w-4" />
        </Button>
      </div>
    </div>
  );
}

export default function SecurityPage() {
  const { t } = useTranslation('security');
  const { toast } = useToast();
  const [isExporting, setIsExporting] = useState(false);
  // What the audit log on show is filtered by; nothing while the events tab is open.
  const [exportFilter, setExportFilter] = useState<AuditFilter>({});
  const tabs: PageTab[] = [
    { value: 'events', label: t('SecurityPage.tabs.securityEvents'), content: <SecurityEventsTab /> },
    { value: 'audit',  label: t('SecurityPage.tabs.auditLogs'),      content: <AuditLogsTab onFilter={setExportFilter} /> },
  ];

  // POST /audit/export returns a StreamingResponse (CSV/JSON blob with a
  // Content-Disposition filename). The header action is shared across both tabs
  // and the endpoint only exports the audit log, so its label says so. It takes
  // the filters of that tab. We pull the filename from the Content-Disposition
  // header when present and fall back to a timestamped default. Truncation
  // (X-Result-Truncated) is surfaced via toast.
  const handleExport = async () => {
    if (isExporting) return;
    setIsExporting(true);
    try {
      const response = await api.post(
        '/audit/export',
        { format: 'csv', ...exportFilter },
        { responseType: 'blob' },
      );

      const disposition = response.headers?.['content-disposition'] as string | undefined;
      const match = disposition?.match(/filename="?([^"]+)"?/);
      const filename =
        match?.[1] ||
        `audit_export_${fileNameTime()}.csv`;

      const truncated = response.headers?.['x-result-truncated'] === 'true';
      const [limit, total] = [response.headers?.['x-result-limit'], response.headers?.['x-result-total']].map(Number);
      await saveServerCsv(truncated ? `${cutFileName(filename.replace(/\.csv$/, ''), limit, total)}.csv` : filename, new Blob([response.data]));
      if (truncated) {
        toast({
          title: t('SecurityPage.export.truncatedTitle'),
          description: t('SecurityPage.export.truncatedDescription', {
            limit: response.headers?.['x-result-limit'] ?? '',
            total: response.headers?.['x-result-total'] ?? '',
          }),
        });
      } else {
        toast({
          title: t('SecurityPage.export.successTitle'),
          description: t(Object.keys(exportFilter).length ? 'SecurityPage.export.successDescription' : 'SecurityPage.export.successWhole'),
        });
      }
    } catch (err) {
      toast({
        title: t('SecurityPage.export.errorTitle'),
        description: getApiErrorMessage(await withJsonErrorBody(err), t('SecurityPage.export.errorDescription')),
        variant: 'destructive',
      });
    } finally {
      setIsExporting(false);
    }
  };

  return (
    <div className="space-y-6">
        {/* Header */}
        <motion.div
          initial={{ opacity: 0, y: -20 }}
          animate={{ opacity: 1, y: 0 }}
        >
          <PageHeader
            title={t('SecurityPage.title')}
            titleBadge={<CapabilityMaturityBadge capabilityId="audit_log" />}
            description={t('SecurityPage.description')}
            icon={Shield}
            secondaryActions={[
              {
                label: t('SecurityPage.actions.export'),
                icon: Download,
                onClick: handleExport,
                loading: isExporting,
                disabled: isExporting,
              }
            ]}
          />
        </motion.div>

        <PageTabs basePath="/security" tabs={tabs} />
      </div>
  );
}

// Security Events Tab
function SecurityEventsTab() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('security');
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useRememberedState<string>('severityFilter', 'all');
  const [page, setPage] = useRememberedState<number>('eventsPage', 1);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);

  // NOTE: SecurityEventRecord has no site_id column, so the backend cannot
  // site-filter these events. We intentionally do NOT send `site_id` here (and
  // omit selectedSiteId from the queryKey) so the global site filter doesn't
  // imply filtering that can't happen or trigger misleading refetches. The
  // Audit Logs tab DOES site-filter (AuditLogRecord has site_id).
  const {
    data: eventsData,
    isLoading,
    isError,
    refetch,
    isPlaceholderData: waiting,
  } = useQuery({
    queryKey: ['security-events', search, severityFilter, page],
    placeholderData: keepWhilePaging(['security-events', search, severityFilter, page], 3),
    queryFn: async () => {
      const params: any = { per_page: PER_PAGE, page };
      if (search) params.search = search;
      if (severityFilter !== 'all') params.severity = severityFilter;
      const response = await securityApi.getEvents(params);
      return response.data;
    },
  });

  const events: SecurityEvent[] = eventsData?.items || [];
  const [shownPage] = usePageTurn(page, waiting);
  useStepBack(page, eventsData && Math.ceil((eventsData.total ?? 0) / PER_PAGE), setPage);

  // Backend (/audit/security-events) does not send a `severity` field, it
  // sends `risk_score`. Derive a display severity from risk_score so badges
  // and stats remain meaningful without faking a backend column.
  const deriveSeverity = (event: SecurityEvent): string => {
    if (event.severity) return event.severity;
    const score = event.risk_score ?? 0;
    if (score >= 80) return 'critical';
    if (score >= 50) return 'high';
    if (score >= 20) return 'medium';
    return 'low';
  };

  const getSeverityColor = (severity?: string) => {
    switch ((severity ?? 'info').toLowerCase()) {
      case 'critical':
        return 'bg-destructive/10 text-destructive border-destructive/20';
      case 'high':
        return 'bg-degraded/10 text-degraded border-degraded/20';
      case 'medium':
        return 'bg-warning/10 text-warning border-warning/20';
      case 'low':
        return 'bg-primary/10 text-primary border-primary/20';
      default:
        return 'bg-muted text-muted-foreground border-border';
    }
  };

  const getSeverityIcon = (severity?: string) => {
    switch ((severity ?? 'info').toLowerCase()) {
      case 'critical':
        return <XCircle className="h-4 w-4" />;
      case 'high':
        return <AlertTriangle className="h-4 w-4" />;
      case 'medium':
        return <AlertCircle className="h-4 w-4" />;
      case 'low':
        return <Info className="h-4 w-4" />;
      default:
        return <Info className="h-4 w-4" />;
    }
  };

  const getEventIcon = (eventType: string) => {
    switch (eventType) {
      case 'login_success':
        return <LogIn className="h-4 w-4 text-success" />;
      case 'login_failed':
        return <LogIn className="h-4 w-4 text-destructive" />;
      case 'logout':
        return <LogOut className="h-4 w-4 text-info" />;
      case 'password_change':
        return <Key className="h-4 w-4 text-warning" />;
      case 'mfa_enabled':
      case 'mfa_disabled':
        return <Shield className="h-4 w-4 text-purple-500" />;
      case 'account_locked':
        return <Lock className="h-4 w-4 text-destructive" />;
      case 'account_unlocked':
        return <Unlock className="h-4 w-4 text-success" />;
      case 'user_created':
        return <UserPlus className="h-4 w-4 text-info" />;
      case 'permission_change':
        return <Settings className="h-4 w-4 text-warning" />;
      default:
        return <AlertCircle className="h-4 w-4 text-muted-foreground" />;
    }
  };

  // Stats: `total` is the server's count, the other three can only count the
  // rows of this page and say so. The answer has no `severity` (derived from
  // risk_score) and no review state, only `success`.
  const shown = events.length;
  const amongShown = t('SecurityPage.stats.amongShown', { count: shown });
  const stats = {
    total: eventsData?.total ?? shown,
    critical: events.filter((e) => deriveSeverity(e) === 'critical').length,
    high: events.filter((e) => deriveSeverity(e) === 'high').length,
    failed: events.filter((e) => e.success === false).length,
  };

  return (
    <div className="space-y-6">
      {isError && (
        <Card role="alert" className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('SecurityPage.errors.partialLoad')}</span>
          </CardContent>
        </Card>
      )}

      {/* Stats */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
      >
        <StatsGrid
          columns={4}
          isLoading={isLoading}
          unavailable={isError && !eventsData}
          stats={[
            { title: t('SecurityPage.stats.totalEvents'), value: stats.total, icon: Shield, variant: 'primary' },
            { title: t('SecurityPage.stats.critical'), value: stats.critical, icon: XCircle, variant: 'destructive', description: amongShown },
            { title: t('SecurityPage.stats.highSeverity'), value: stats.high, icon: AlertTriangle, variant: 'warning', description: amongShown },
            { title: t('SecurityPage.stats.failed'), value: stats.failed, icon: AlertCircle, variant: 'info', description: amongShown },
          ]}
        />
      </motion.div>

      {/* Filters */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.1 }}
        className="flex flex-col sm:flex-row gap-4"
      >
        <div className="relative flex-1">
          <SearchBar
            value={search}
            onChange={(v) => { setSearch(v); setPage(1); }}
            placeholder={t('SecurityPage.events.searchPlaceholder')}
            resultCount={eventsData?.total ?? events.length} resultsPending={isLoading || isError}
          />
        </div>
        <Select value={severityFilter} onValueChange={(v) => { setSeverityFilter(v); setPage(1); }}>
          <SelectTrigger aria-label={t('common:filterLabels.severity')} className="w-auto min-w-[150px] max-w-[280px]">
            <SelectValue placeholder={t('SecurityPage.events.severityPlaceholder')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('SecurityPage.severity.all')}</SelectItem>
            <SelectItem value="critical">{t('SecurityPage.severity.critical')}</SelectItem>
            <SelectItem value="high">{t('SecurityPage.severity.high')}</SelectItem>
            <SelectItem value="medium">{t('SecurityPage.severity.medium')}</SelectItem>
            <SelectItem value="low">{t('SecurityPage.severity.low')}</SelectItem>
          </SelectContent>
        </Select>
        <Button aria-label={t('common:refresh')} variant="outline" size="icon" onClick={() => refetch()}>
          <RefreshCw className="h-4 w-4" />
        </Button>
      </motion.div>

      {/* Events List */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.2 }}
      >
        {isLoading ? (
          <Card>
            <CardContent noOffset className="space-y-4 p-6">
              {Array.from({ length: 5 }).map((_, i) => (
                <div key={i} className="flex items-center gap-4">
                  <Skeleton className="h-10 w-10 rounded-lg" />
                  <div className="space-y-2 flex-1">
                    <Skeleton className="h-4 w-[300px]" />
                    <Skeleton className="h-3 w-[200px]" />
                  </div>
                  <Skeleton className="h-6 w-20" />
                </div>
              ))}
            </CardContent>
          </Card>
        ) : events.length === 0 && isError ? (
          <ErrorState onRetry={() => void refetch()} variant="card" />
        ) : events.length === 0 ? (
          search.trim() ? (
            <SearchEmptyState query={search} onClear={() => setSearch('')} variant="card" />
          ) : severityFilter !== 'all' ? (
            <EmptyState
              icon={Shield}
              title={t('common:SearchBar.noMatchTitle')}
              description={t('SecurityPage.events.filterEmpty')}
              action={{ label: t('SecurityPage.common.showAll'), icon: X, onClick: () => { setSeverityFilter('all'); setPage(1); } }}
              variant="card"
            />
          ) : (
            <EmptyState
              icon={Shield}
              title={t('SecurityPage.events.emptyTitle')}
              description={t('SecurityPage.events.emptyDescription')}
              variant="card"
            />
          )
        ) : (
          <Card>
            <CardContent className="p-0">
              <ScrollArea key={shownPage} className="h-[500px]">
                <div className={cn('divide-y', waiting && WAITING_ROWS)} aria-busy={waiting || undefined}>
                  {events.map((event) => (
                    <div
                      key={event.id}
                      role="button"
                      tabIndex={0}
                      className="p-4 hover:bg-muted/30 cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                      onClick={() => setSelectedEvent(event)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setSelectedEvent(event);
                        }
                      }}
                    >
                      <div className="flex items-start gap-3 sm:gap-4">
                        <div className="hidden h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-muted sm:flex">
                          {getEventIcon(event.event_type)}
                        </div>
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="font-medium">
                              {securityEventText(t, event.event_type)}
                            </span>
                            <Badge className={getSeverityColor(deriveSeverity(event))}>
                              {getSeverityIcon(deriveSeverity(event))}
                              <span className="ml-1">{statusText(t, deriveSeverity(event))}</span>
                            </Badge>
                            {event.success === false && (
                              <Badge variant="outline" className="text-warning border-warning/20">
                                {t('SecurityPage.events.failed')}
                              </Badge>
                            )}
                          </div>
                          <p className="text-sm text-muted-foreground mt-1">
                            {t('SecurityPage.events.eventFrom', { source: event.user_email || event.ip_address || t('SecurityPage.events.unknownSource') })}
                          </p>
                          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 mt-2 text-xs text-muted-foreground">
                            {event.user_email && (
                              <span className="flex items-center gap-1">
                                <User className="h-3 w-3" />
                                {event.user_email}
                              </span>
                            )}
                            {event.ip_address && (
                              <span className="flex items-center gap-1">
                                <Globe className="h-3 w-3" />
                                {event.ip_address}
                              </span>
                            )}
                            <span className="flex items-center gap-1">
                              <Clock className="h-3 w-3" />
                              {relativeTimeLabel(event.timestamp)}
                            </span>
                          </div>
                        </div>
                        {(event.risk_score ?? 0) > 0 && (
                          <div className="text-right">
                            <span className="text-sm font-medium">{t('SecurityPage.fields.riskScore')}</span>
                            <p className={`text-lg font-bold ${
                              event.risk_score! >= 80 ? 'text-destructive' :
                              event.risk_score! >= 50 ? 'text-degraded' :
                              'text-success'
                            }`}>
                              {event.risk_score}
                            </p>
                          </div>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </ScrollArea>
              <ListPages page={shownPage} total={eventsData?.total ?? 0} waiting={waiting} onPage={setPage} />
            </CardContent>
          </Card>
        )}
      </motion.div>

      {/* Event Detail Dialog */}
      <Dialog open={!!selectedEvent} onOpenChange={(open) => !open && setSelectedEvent(null)}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              {selectedEvent && getEventIcon(selectedEvent.event_type)}
              {securityEventText(t, selectedEvent?.event_type)}
            </DialogTitle>
            <DialogDescription>
              {selectedEvent?.timestamp && absoluteTime(selectedEvent.timestamp)}
            </DialogDescription>
          </DialogHeader>
          {selectedEvent && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <p className="text-sm font-medium">{t('SecurityPage.fields.severity')}</p>
                  <Badge className={getSeverityColor(deriveSeverity(selectedEvent))}>
                    {statusText(t, deriveSeverity(selectedEvent))}
                  </Badge>
                </div>
                <div>
                  <p className="text-sm font-medium">{t('SecurityPage.fields.status')}</p>
                  <Badge variant={selectedEvent.success === false ? 'outline' : 'default'}>
                    {selectedEvent.success === false ? t('SecurityPage.events.failed') : t('SecurityPage.events.succeeded')}
                  </Badge>
                </div>
                {selectedEvent.user_email && (
                  <div>
                    <p className="text-sm font-medium">{t('SecurityPage.fields.user')}</p>
                    <p className="text-sm text-muted-foreground">{selectedEvent.user_email}</p>
                  </div>
                )}
                {selectedEvent.ip_address && (
                  <div>
                    <p className="text-sm font-medium">{t('SecurityPage.fields.ipAddress')}</p>
                    <p className="text-sm text-muted-foreground">{selectedEvent.ip_address}</p>
                  </div>
                )}
                {selectedEvent.risk_score != null && (
                  <div>
                    <p className="text-sm font-medium">{t('SecurityPage.fields.riskScore')}</p>
                    <p className={`text-lg font-bold ${
                      selectedEvent.risk_score >= 80 ? 'text-destructive' :
                      selectedEvent.risk_score >= 50 ? 'text-degraded' :
                      'text-success'
                    }`}>
                      {selectedEvent.risk_score}/100
                    </p>
                  </div>
                )}
              </div>
              {Object.keys(selectedEvent.details ?? {}).length > 0 && (
                <div>
                  <p className="text-sm font-medium mb-2">{t('SecurityPage.fields.additionalDetails')}</p>
                  <pre className="text-xs bg-muted p-3 rounded-lg overflow-auto max-h-40">
                    {JSON.stringify(selectedEvent.details, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}

// Audit Logs Tab
/** The filters of the audit log, as the list and the export take them. */
interface AuditFilter { search?: string; actions?: string[]; site_id?: string }

function AuditLogsTab({ onFilter }: { onFilter: (filter: AuditFilter) => void }) {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('security');
  const [search, setSearch] = useState('');
  const [actionFilter, setActionFilter] = useRememberedState<string>('actionFilter', 'all');
  const [page, setPage] = useRememberedState<number>('auditPage', 1);
  const [selectedLog, setSelectedLog] = useState<AuditLog | null>(null);
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  const filter = useMemo<AuditFilter>(() => ({
    ...(search ? { search } : {}),
    ...(actionFilter === 'all' ? {} : { actions: actionNames(actionFilter) }),
    ...(selectedSiteId ? { site_id: selectedSiteId } : {}),
  }), [search, actionFilter, selectedSiteId]);

  // The export in the header holds the rows on show, and everything again once this tab is left.
  useEffect(() => {
    onFilter(filter);
    return () => onFilter({});
  }, [filter, onFilter]);

  const auditKey = ['audit-logs', search, actionFilter, page, { siteId: selectedSiteId }];
  const {
    data: logsData,
    isLoading,
    isError,
    refetch,
    isPlaceholderData: waiting,
  } = useQuery({
    queryKey: auditKey,
    placeholderData: keepWhilePaging(auditKey, 3),
    queryFn: async () => {
      const response = await auditApi.getLogs({ ...filter, per_page: PER_PAGE, page });
      return response.data;
    },
  });

  const logs: AuditLog[] = logsData?.items || [];
  const [shownPage] = usePageTurn(page, waiting);
  useFirstPageOf(selectedSiteId ?? '', () => setPage(1));
  useStepBack(page, logsData && Math.ceil((logsData.total ?? 0) / PER_PAGE), setPage);

  const getStatusColor = (status: string) => {
    switch (status.toLowerCase()) {
      case 'success':
        return 'bg-success/10 text-success border-success/20';
      case 'failure':
      case 'failed':
        return 'bg-destructive/10 text-destructive border-destructive/20';
      default:
        return 'bg-muted text-muted-foreground border-border';
    }
  };

  const getActionIcon = (action: string) => {
    if (action.includes('create')) return <Plus className="h-4 w-4 text-success" />;
    if (action.includes('update')) return <Settings className="h-4 w-4 text-info" />;
    if (action.includes('delete')) return <XCircle className="h-4 w-4 text-destructive" />;
    if (action.includes('login')) return <LogIn className="h-4 w-4 text-purple-500" />;
    if (action.includes('logout')) return <LogOut className="h-4 w-4 text-muted-foreground" />;
    return <Clock className="h-4 w-4 text-muted-foreground" />;
  };

  return (
    <div className="space-y-6">
      {/* Filters */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        className="flex flex-col sm:flex-row gap-4"
      >
        <div className="relative flex-1">
          <SearchBar
            value={search}
            onChange={(v) => { setSearch(v); setPage(1); }}
            placeholder={t('SecurityPage.audit.searchPlaceholder')}
            resultCount={logsData?.total ?? logs.length} resultsPending={isLoading || isError}
          />
        </div>
        <Select value={actionFilter} onValueChange={(v) => { setActionFilter(v); setPage(1); }}>
          <SelectTrigger aria-label={t('common:filterLabels.action')} className="sm:w-auto sm:min-w-[190px] sm:max-w-[280px]">
            <SelectValue placeholder={t('SecurityPage.audit.actionPlaceholder')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('SecurityPage.actionFilter.all')}</SelectItem>
            <SelectItem value="create">{t('SecurityPage.actionFilter.create')}</SelectItem>
            <SelectItem value="update">{t('SecurityPage.actionFilter.update')}</SelectItem>
            <SelectItem value="delete">{t('SecurityPage.actionFilter.delete')}</SelectItem>
            <SelectItem value="login">{t('SecurityPage.actionFilter.login')}</SelectItem>
            <SelectItem value="logout">{t('SecurityPage.actionFilter.logout')}</SelectItem>
          </SelectContent>
        </Select>
        <Button aria-label={t('common:refresh')} variant="outline" size="icon" onClick={() => refetch()}>
          <RefreshCw className="h-4 w-4" />
        </Button>
      </motion.div>

      {isError && (
        <Card role="alert" className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('SecurityPage.errors.partialLoad')}</span>
          </CardContent>
        </Card>
      )}

      {/* Logs List */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.1 }}
      >
        <Card>
          <CardContent className="p-0">
            {isLoading ? (
              <div className="space-y-4 p-6">
                {Array.from({ length: 5 }).map((_, i) => (
                  <div key={i} className="flex items-center gap-4">
                    <Skeleton className="h-10 w-10 rounded-lg" />
                    <div className="space-y-2 flex-1">
                      <Skeleton className="h-4 w-[300px]" />
                      <Skeleton className="h-3 w-[200px]" />
                    </div>
                    <Skeleton className="h-6 w-20" />
                  </div>
                ))}
              </div>
            ) : logs.length === 0 && isError ? (
              <ErrorState onRetry={() => void refetch()} variant="card" />
            ) : logs.length === 0 ? (
              search.trim() ? (
                <SearchEmptyState query={search} onClear={() => setSearch('')} variant="card" />
              ) : actionFilter !== 'all' || selectedSiteId ? (
                <EmptyState
                  icon={Clock}
                  title={t('common:SearchBar.noMatchTitle')}
                  description={t('SecurityPage.audit.filterEmpty')}
                  action={actionFilter !== 'all'
                    ? { label: t('SecurityPage.common.showAll'), icon: X, onClick: () => { setActionFilter('all'); setPage(1); } }
                    : undefined}
                  variant="card"
                />
              ) : (
                <EmptyState
                  icon={Clock}
                  title={t('SecurityPage.audit.emptyTitle')}
                  description={t('SecurityPage.audit.emptyDescription')}
                  variant="card"
                />
              )
            ) : (
              <ScrollArea key={shownPage} className="h-[500px]">
                <div className={cn('divide-y', waiting && WAITING_ROWS)} aria-busy={waiting || undefined}>
                  {logs.map((log) => (
                    <div
                      key={log.id}
                      role="button"
                      tabIndex={0}
                      className="p-4 hover:bg-muted/30 cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                      onClick={() => setSelectedLog(log)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setSelectedLog(log);
                        }
                      }}
                    >
                      <div className="flex items-start gap-3 sm:gap-4">
                        <div className="hidden h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-muted sm:flex">
                          {getActionIcon(log.action)}
                        </div>
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="font-medium">
                              {auditActionText(t, log.action)}
                            </span>
                            <Badge variant="outline">{resourceTypeText(t, log.resource_type)}</Badge>
                            <Badge className={getStatusColor(log.status)}>
                              {log.status === 'success' ? (
                                <CheckCircle className="h-3 w-3 mr-1" />
                              ) : (
                                <XCircle className="h-3 w-3 mr-1" />
                              )}
                              {statusText(t, log.status)}
                            </Badge>
                          </div>
                          <p className="text-sm text-muted-foreground mt-1">
                            {log.resource_name || log.resource_id || t('SecurityPage.common.notAvailable')}
                          </p>
                          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 mt-2 text-xs text-muted-foreground">
                            {log.actor_name && (
                              <span className="flex items-center gap-1">
                                <User className="h-3 w-3" />
                                {log.actor_name}
                              </span>
                            )}
                            {log.ip_address && (
                              <span className="flex items-center gap-1">
                                <Globe className="h-3 w-3" />
                                {log.ip_address}
                              </span>
                            )}
                            <span className="flex items-center gap-1">
                              <Clock className="h-3 w-3" />
                              {relativeTimeLabel(log.timestamp)}
                            </span>
                          </div>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </ScrollArea>
            )}
            {logs.length > 0 && <ListPages page={shownPage} total={logsData?.total ?? 0} waiting={waiting} onPage={setPage} />}
          </CardContent>
        </Card>
      </motion.div>

      {/* Log Detail Dialog */}
      <Dialog open={!!selectedLog} onOpenChange={(open) => !open && setSelectedLog(null)}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              {selectedLog && getActionIcon(selectedLog.action)}
              {selectedLog?.action ? auditActionText(t, selectedLog.action) : null}
            </DialogTitle>
            <DialogDescription>
              {selectedLog?.timestamp && absoluteTime(selectedLog.timestamp)}
            </DialogDescription>
          </DialogHeader>
          {selectedLog && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <p className="text-sm font-medium">{t('SecurityPage.fields.status')}</p>
                  <Badge className={getStatusColor(selectedLog.status)}>
                    {statusText(t, selectedLog.status)}
                  </Badge>
                </div>
                <div>
                  <p className="text-sm font-medium">{t('SecurityPage.fields.resourceType')}</p>
                  <Badge variant="outline">{resourceTypeText(t, selectedLog.resource_type)}</Badge>
                </div>
                {selectedLog.actor_name && (
                  <div>
                    <p className="text-sm font-medium">{t('SecurityPage.fields.actor')}</p>
                    <p className="text-sm text-muted-foreground">{selectedLog.actor_name}</p>
                  </div>
                )}
                {selectedLog.ip_address && (
                  <div>
                    <p className="text-sm font-medium">{t('SecurityPage.fields.ipAddress')}</p>
                    <p className="text-sm text-muted-foreground">{selectedLog.ip_address}</p>
                  </div>
                )}
                {selectedLog.resource_name && (
                  <div>
                    <p className="text-sm font-medium">{t('SecurityPage.fields.resource')}</p>
                    <p className="text-sm text-muted-foreground">{selectedLog.resource_name}</p>
                  </div>
                )}
              </div>
              {Object.keys(selectedLog.changes ?? {}).length > 0 && (
                <div>
                  <p className="text-sm font-medium mb-2">{t('SecurityPage.fields.changes')}</p>
                  <pre className="text-xs bg-muted p-3 rounded-lg overflow-auto max-h-60">
                    {JSON.stringify(selectedLog.changes, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
