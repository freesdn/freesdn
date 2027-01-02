// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Enterprise Logs & Audit Trail
 *
 * THE unified chronological stream for everything that happened in the system.
 * Two focused tabs:
 *   1. Overview  - Bird-eye system health (KPIs, charts, needs-attention with nav links)
 *   2. All Logs  - Unified audit+security log stream (search, filters, live, export)
 *
 * Other domains own their own pages:
 *   /security   - Security events, audit logs, failed logins, IP blocks, anomalies
 *   /incidents  - Incident lifecycle, correlation rules
 *   /alerts     - Alert triage & acknowledge
 */
import React, { useState, useMemo, useCallback } from 'react';
import { useFirstPageOf, useStepBack } from '@/hooks/useStepBack';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import { useNavigate, useParams, useSearchParams, Link } from 'react-router-dom';
import { PageHeader } from '@/components/layout';
import { ReadProblem } from '@/components/ui/empty-state';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import {
  ScrollText, Download, RefreshCw, AlertTriangle, AlertCircle,
  Info, CheckCircle, Bug, Clock, Server, User, Globe,
  Shield, Activity, TrendingUp, ChevronDown, ChevronRight,
  Pause, Play, X, Eye, ShieldAlert, Flame, Lock,
  HeartPulse, Gauge, ArrowUpRight, ArrowDownRight,
  LayoutDashboard, List, Ban, Skull, Zap, Radio,
  Fingerprint, ExternalLink, CheckCircle2,
} from 'lucide-react';
import { usePageTurn } from '@/hooks/usePageTurn';
import { keepWhilePaging, WAITING_ROWS } from '@/lib/paging';
import { cn } from '@/lib/utils';
import { SearchBar } from '@/components/ui/search-bar';
import { useToast } from '@/hooks/use-toast';
import { CopyButton } from '@/components/ui/copy-button';
import { useAuthStore } from '@/stores/authStore';
import { api } from '@/lib/api';
import { parseISO, isValid } from 'date-fns';
import { getApiErrorMessage } from '@/lib/api/errors';
import { cutFileName, saveServerCsv } from '@/lib/csv';
import { localDate } from '@/lib/localInput';
import { saveFile } from '@/lib/saveFile';
import { formatLocale, formatDateTime } from '@/lib/formatLocale';
import { relativeTime } from '@/lib/relativeTime';
import { statusText } from '@/lib/statusText';
import { formatDecimal, formatPercent } from '@/lib/number';
import { pressable, PRESSABLE_FOCUS, opensPage } from '@/lib/pressable';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { useRememberedState } from '@/hooks/useRememberedState';
import { formatElapsedMs } from '@/lib/duration';

// ----------------------------------------------------------------
// Constants & Types
// ----------------------------------------------------------------

const LOG_LEVELS = {
  debug:    { labelKey: 'levels.debug',    color: 'bg-muted-foreground', textColor: 'text-muted-foreground', icon: Bug,          bgLight: 'bg-muted' },
  info:     { labelKey: 'levels.info',     color: 'bg-primary',          textColor: 'text-primary',          icon: Info,         bgLight: 'bg-primary/10' },
  warning:  { labelKey: 'levels.warning',  color: 'bg-warning',        textColor: 'text-warning',        icon: AlertTriangle, bgLight: 'bg-warning/10' },
  error:    { labelKey: 'levels.error',    color: 'bg-destructive',      textColor: 'text-destructive',      icon: AlertCircle,  bgLight: 'bg-destructive/10' },
  critical: { labelKey: 'levels.critical', color: 'bg-destructive',      textColor: 'text-destructive',      icon: Skull,        bgLight: 'bg-destructive/10' },
  success:  { labelKey: 'levels.success',  color: 'bg-success',        textColor: 'text-success',        icon: CheckCircle,  bgLight: 'bg-success/10' },
} as const;

const LOG_SOURCES = {
  api:       { labelKey: 'sources.api',       icon: Globe,    color: 'text-blue-500' },
  auth:      { labelKey: 'sources.auth',      icon: Shield,   color: 'text-purple-500' },
  device:    { labelKey: 'sources.device',    icon: Server,   color: 'text-cyan-500' },
  system:    { labelKey: 'sources.system',    icon: Activity, color: 'text-green-500' },
  user:      { labelKey: 'sources.user',      icon: User,     color: 'text-indigo-500' },
  network:   { labelKey: 'sources.network',   icon: Globe,    color: 'text-teal-500' },
  scheduler: { labelKey: 'sources.scheduler', icon: Clock,    color: 'text-orange-500' },
} as const;

const TIME_RANGES = [
  { value: '1h',  labelKey: 'timeRanges.1h',  hours: 1 },
  { value: '6h',  labelKey: 'timeRanges.6h',  hours: 6 },
  { value: '24h', labelKey: 'timeRanges.24h', hours: 24 },
  { value: '7d',  labelKey: 'timeRanges.7d',  hours: 168 },
  { value: '30d', labelKey: 'timeRanges.30d', hours: 720 },
];

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'text-destructive-foreground bg-destructive border-destructive',
  high:     'text-destructive bg-destructive/10 border-destructive/30',
  medium:   'text-warning bg-warning/10 border-warning/30',
  low:      'text-info bg-info/10 border-info/30',
  error:    'text-destructive bg-destructive/10 border-destructive/30',
  info:     'text-muted-foreground bg-muted border-border',
};

// The most rows one export of an older server holds (50 pages of 200). It cut the file there without a word; a newer
// one holds more and says with the header X-Export-Truncated that it ended early.
const EXPORT_MAX_ROWS = 10_000;

/** The rows in an exported file. A CSV message may hold line breaks: only those outside quotes end a row. */
async function exportedRows(file: Blob, fmt: string): Promise<number> {
  const text = await file.text();
  if (fmt === 'json') return (JSON.parse(text) as unknown[]).length;
  let lines = 0;
  let quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '"') quoted = !quoted;
    else if (text[i] === '\n' && !quoted) lines += 1;
  }
  return lines - 1; // the header
}

// ----------------------------------------------------------------
// Interfaces
// ----------------------------------------------------------------

interface LogEntry {
  id: string;
  timestamp: string;
  level: string;
  source: string;
  message: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  details?: Record<string, any>;
  user_id?: string;
  user_email?: string;
  ip_address?: string;
  request_id?: string;
  duration_ms?: number;
  site_id?: string;
  site_name?: string;
  device_id?: string;
  device_name?: string;
  stack_trace?: string;
}

interface LogListResponse {
  items: LogEntry[];
  total: number;
  page: number;
  per_page: number;
  pages: number;
}

/** `start` (ISO, with its zone) names the day too; older servers send only the hour. */
interface HourlyCount { hour: string; start?: string | null; count: number; errors: number }

interface LogStatsResponse {
  total: number;
  by_level: Record<string, number>;
  by_source: Record<string, number>;
  by_hour: HourlyCount[];
  error_rate: number;
  avg_duration_ms: number | null;
}

interface SystemHealth {
  total_events_24h: number;
  total_events_7d: number;
  error_count_24h: number;
  warning_count_24h: number;
  critical_count_24h: number;
  success_rate: number;
  /** null: kept from this account. */
  failed_logins_24h: number | null;
  active_ip_blocks: number | null;
  unresolved_anomalies: number;
  open_incidents: number;
  event_trend: number;
  error_trend: number;
  needs_attention: { type: string; id: string; title: string; severity: string; timestamp: string }[];
  avg_response_ms: number | null;
  p95_response_ms: number | null;
  daily_histogram: { date: string; total: number; errors: number; warnings: number }[];
}

// ----------------------------------------------------------------
// API functions
// ----------------------------------------------------------------

async function fetchLogs(params: {
  page?: number; per_page?: number; level?: string; source?: string;
  search?: string; start_date?: string; site_id?: string;
}): Promise<LogListResponse> {
  const sp = new URLSearchParams();
  if (params.page)       sp.set('page', params.page.toString());
  if (params.per_page)   sp.set('per_page', params.per_page.toString());
  if (params.level)      sp.set('level', params.level);
  if (params.source)     sp.set('source', params.source);
  if (params.search)     sp.set('search', params.search);
  if (params.start_date) sp.set('start_date', params.start_date);
  if (params.site_id)    sp.set('site_id', params.site_id);
  return (await api.get(`/logs?${sp.toString()}`)).data;
}

async function fetchStats(hours: number, siteId?: string): Promise<LogStatsResponse> {
  const sp = new URLSearchParams();
  sp.set('hours', hours.toString());
  if (siteId) sp.set('site_id', siteId);
  return (await api.get(`/logs/stats?${sp.toString()}`)).data;
}

async function fetchHealth(): Promise<SystemHealth> {
  return (await api.get('/logs/health')).data;
}

// ----------------------------------------------------------------
// Shared sub-components
// ----------------------------------------------------------------

function MetricCard({
  title, value, icon: Icon, color = 'primary', subtitle, trend, className, onClick,
}: {
  title: string; value: string | number; icon: React.ElementType;
  color?: 'primary' | 'success' | 'warning' | 'error' | 'muted';
  subtitle?: string; trend?: number; className?: string; onClick?: () => void;
}) {
  const { t } = useTranslation('logs');
  const palette: Record<string, string> = {
    primary: 'bg-primary/10 text-primary',
    success: 'bg-success/10 text-success',
    warning: 'bg-warning/10 text-warning',
    error:   'bg-destructive/10 text-destructive',
    muted:   'bg-muted text-muted-foreground',
  };
  return (
    <Card className={cn('border-border/50', onClick && cn('cursor-pointer hover:border-primary/40 transition-colors', PRESSABLE_FOCUS), className)} onClick={onClick} {...pressable(onClick)}>
      <CardContent noOffset className="p-4 max-[23.5rem]:p-3">
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0">
            <p title={title} className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider max-sm:tracking-normal break-words">{title}</p>
            <p className="text-2xl max-sm:text-xl font-bold mt-0.5 whitespace-nowrap">{typeof value === 'number' ? value.toLocaleString(formatLocale()) : value}</p>
            {subtitle && <p className="text-xs text-muted-foreground mt-0.5">{subtitle}</p>}
            {trend !== undefined && trend !== 0 && (
              <div className={cn('flex items-center gap-1 text-xs mt-0.5',
                trend > 0 ? 'text-destructive' : 'text-success'
              )}>
                {trend > 0 ? <ArrowUpRight className="h-3 w-3 shrink-0" /> : <ArrowDownRight className="h-3 w-3 shrink-0" />}
                {t('LogsPage.metric.trendVsPrior', { pct: Math.abs(trend) })}
              </div>
            )}
          </div>
          <div className={cn('p-2.5 rounded-xl flex-shrink-0', palette[color])}>
            <Icon className="h-5 w-5" />
          </div>
        </div>
        {onClick && (
          <div className="flex items-center gap-1 text-[10px] text-muted-foreground mt-2 pt-2 border-t border-border/30">
            <ExternalLink className="h-3 w-3" /> {t('LogsPage.metric.viewDetails')}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function LevelBadge({ level }: { level: string }) {
  const { t } = useTranslation('logs');
  const config = LOG_LEVELS[level as keyof typeof LOG_LEVELS];
  if (!config) return <Badge variant="outline" className="text-[10px]">{level}</Badge>;
  const LIcon = config.icon;
  return (
    <Badge variant="outline" className={cn('gap-1 text-[10px] font-medium border-transparent', config.textColor, config.bgLight)}>
      <LIcon className="h-3 w-3" />
      {t(`LogsPage.${config.labelKey}`)}
    </Badge>
  );
}

function SourceBadge({ source }: { source: string }) {
  const { t } = useTranslation('logs');
  const config = LOG_SOURCES[source as keyof typeof LOG_SOURCES];
  if (!config) return <Badge variant="outline" className="text-[10px]">{source}</Badge>;
  const SIcon = config.icon;
  return (
    <Badge variant="outline" className={cn('gap-1 text-[10px] font-medium bg-transparent', config.color)}>
      <SIcon className="h-3 w-3" />
      {t(`LogsPage.${config.labelKey}`)}
    </Badge>
  );
}

function SeverityBadge({ severity }: { severity: string }) {
  const { t } = useTranslation('common');
  const cls = SEVERITY_COLORS[severity] || SEVERITY_COLORS.info;
  return (
    <Badge variant="outline" className={cn('text-[10px] font-semibold uppercase', cls)}>
      {statusText(t, severity)}
    </Badge>
  );
}

/**
 * The numbers of a bar show under the mouse. For the keyboard the chart is one stop: it opens at the newest bar, the
 * arrow keys, Home and End go along the bars, and a screen reader hears the same words.
 */
function useBarKeys(label: string, words: string[]) {
  const [focused, setFocused] = useState(false);
  const [at, setAt] = useState<number | null>(null);
  const last = words.length - 1;
  const current = Math.min(at ?? last, last);
  const onKeyDown = (e: React.KeyboardEvent) => {
    const next = { ArrowLeft: current - 1, ArrowDown: current - 1, ArrowRight: current + 1, ArrowUp: current + 1, Home: 0, End: last }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    setFocused(true);
    setAt(Math.max(0, Math.min(last, next)));
  };
  return {
    shown: focused ? current : -1,
    chart: {
      role: 'slider', tabIndex: 0, 'aria-label': label, 'aria-readonly': true,
      'aria-valuemin': 1, 'aria-valuemax': last + 1, 'aria-valuenow': current + 1, 'aria-valuetext': words[current],
      // A click on a bar gives the chart the focus too, and showed the numbers of the newest bar beside its own.
      onKeyDown, onFocus: (e: React.FocusEvent) => setFocused(e.currentTarget.matches(':focus-visible')), onBlur: () => setFocused(false),
    } as const,
  };
}

/** 7-day bar chart with errors overlay */
function DailyChart({ label, data, height = 100 }: { label: string; data: { date: string; total: number; errors: number; warnings?: number }[]; height?: number }) {
  const { t } = useTranslation('logs');
  const bars = (data ?? []).map((item) => {
    const day = parseISO(item.date ?? '');
    return {
      ...item,
      dayLabel: isValid(day) ? formatDateTime(day, 'dayMonth') : item.date,
      numbers: t('LogsPage.charts.eventsErrors', { events: t('common:Counted.events', { count: item.total }), errors: t('common:Counted.errors', { count: item.errors }) }),
    };
  });
  const { shown, chart } = useBarKeys(label, bars.map((bar) => `${bar.dayLabel}: ${bar.numbers}`));
  if (!data?.length) return <div className="text-sm text-muted-foreground text-center py-4">{t('LogsPage.charts.noData')}</div>;
  const maxCount = Math.max(...data.map(d => d.total), 1);
  return (
    // The height is the bars'; the dates stand below them. Inside one box of that height the bars were pushed up into the legend.
    <div className="flex items-end gap-1.5 rounded" {...chart}>
      {bars.map((item, i) => {
        const barH = (item.total / maxCount) * height;
        const errH = (item.errors / maxCount) * height;
        const warnH = ((item.warnings || 0) / maxCount) * height;
        return (
          <div key={i} className="min-w-0 flex-1 flex flex-col items-center group relative">
            {/* Centred over the first or last bars the label ran off a phone's screen: those anchor to the inner edge. */}
            <div
              className={cn(
                'absolute -top-7 bg-popover border border-border rounded px-2 py-0.5 text-xs font-mono opacity-0 group-hover:opacity-100 transition-opacity pointer-events-none whitespace-nowrap z-10',
                i === shown && 'opacity-100',
                i < data.length / 3 ? 'left-0' : i >= (data.length * 2) / 3 ? 'right-0' : 'left-1/2 -translate-x-1/2',
              )}
            >
              {item.numbers}
            </div>
            <div className="w-full flex flex-col-reverse relative" style={{ height }}>
              <div className={cn('w-full bg-primary/20 rounded-t transition-all group-hover:bg-primary/40', i === shown && 'bg-primary/40')} style={{ height: barH }} />
              {errH > 0 && (
                <div className="w-full bg-destructive/50 absolute bottom-0 rounded-t" style={{ height: errH }} />
              )}
              {warnH > 0 && (
                <div className="w-full bg-warning/30 absolute rounded-t" style={{ height: warnH, bottom: errH }} />
              )}
            </div>
            <span className="mt-1 whitespace-nowrap text-[9px] text-muted-foreground">{item.dayLabel}</span>
          </div>
        );
      })}
    </div>
  );
}

/** The hour of a bar as the server names it (UTC), with its day where the server says which one it is. */
function hourLabel({ hour, start }: HourlyCount): string {
  const at = start ? parseISO(start) : null;
  if (!at || !isValid(at)) return hour;
  return `${at.toLocaleDateString(formatLocale(), { month: 'short', day: 'numeric', timeZone: 'UTC' })}, ${hour}`;
}

interface ActivityBar { label: string; count: number; errors: number }

/** Over more than three days, one bar for each day of the viewer's time zone: 30 days are up to 720 hours. */
function dayBars(data: HourlyCount[] | undefined): ActivityBar[] | null {
  const hours = (data ?? []).map((bar) => ({ ...bar, at: bar.start ? parseISO(bar.start) : null }));
  const times = hours.flatMap(({ at }) => (at && isValid(at) ? [at.getTime()] : []));
  if (!times.length || times.length < hours.length || Math.max(...times) - Math.min(...times) <= 72 * 3_600_000) return null;
  const days = new Map<string, ActivityBar>();
  for (const { at, count, errors } of hours) {
    const label = formatDateTime(at!, 'dayMonth');
    const day = days.get(label) ?? { label, count: 0, errors: 0 };
    days.set(label, { label, count: day.count + count, errors: day.errors + errors });
  }
  return [...days.values()];
}

/** Bars of activity, one for each hour or day */
function ActivityChart({ label, data, height = 60 }: { label: string; data: ActivityBar[]; height?: number }) {
  const { t } = useTranslation('logs');
  const words = (data ?? []).map((item) => `${item.label} · ${t('common:Counted.events', { count: item.count })}`);
  const { shown, chart } = useBarKeys(label, words);
  if (!data?.length) return <div className="text-sm text-muted-foreground text-center py-4">{t('LogsPage.charts.noData')}</div>;
  const maxCount = Math.max(...data.map(d => d.count), 1);
  return (
    // Three days are up to 72 bars: the gaps between them alone would take much of the card.
    <div className={cn('flex items-end rounded', data.length <= 48 && 'gap-0.5')} style={{ height }} {...chart}>
      {data.map((item, i) => {
        const barH = (item.count / maxCount) * height;
        const errH = (item.errors / maxCount) * height;
        return (
          <div key={i} className="min-w-0 flex-1 group relative">
            {/* As in the day chart: over the first or last bars the label anchors to the inner edge. */}
            <div
              className={cn(
                'absolute -top-6 bg-popover border border-border rounded px-1.5 py-0.5 text-[10px] font-mono opacity-0 group-hover:opacity-100 transition-opacity pointer-events-none whitespace-nowrap z-10',
                i === shown && 'opacity-100',
                i < data.length / 3 ? 'left-0' : i >= (data.length * 2) / 3 ? 'right-0' : 'left-1/2 -translate-x-1/2',
              )}
            >
              {words[i]}
            </div>
            <div className="w-full flex flex-col-reverse" style={{ height }}>
              <div className={cn('w-full bg-primary/30 rounded-t transition-all group-hover:bg-primary/50', i === shown && 'bg-primary/50')} style={{ height: barH }} />
              {errH > 0 && <div className="w-full bg-destructive/50 absolute bottom-0 rounded-t" style={{ height: errH }} />}
            </div>
          </div>
        );
      })}
    </div>
  );
}

/**
 * Whether the bars are hours one after the other. Older servers add all days up by the hour of the day, so their hours
 * only ever rise; one that comes again, or falls back to 00:00, is an hour of its own. So is one that has a start.
 */
function hoursInOrder(data: HourlyCount[] | undefined): boolean {
  return (data ?? []).some((bar, i, all) => !!bar.start || (i > 0 && bar.hour <= all[i - 1].hour));
}

/** Level distribution horizontal bars */
function LevelDistribution({ data }: { data: Record<string, number> }) {
  const { t } = useTranslation('logs');
  const safeData = data ?? {};
  const total = Object.values(safeData).reduce((a, b) => a + b, 0) || 1;
  const ordered = ['critical', 'error', 'warning', 'info', 'success', 'debug'];
  return (
    <div className="space-y-1.5">
      {ordered.filter(k => (safeData[k] || 0) > 0).map(key => {
        const config = LOG_LEVELS[key as keyof typeof LOG_LEVELS];
        if (!config) return null;
        const count = safeData[key] || 0;
        const pct = (count / total) * 100;
        return (
          <div key={key} className="flex items-center gap-2">
            <span className={cn('text-[10px] font-medium w-14 text-right', config.textColor)}>{t(`LogsPage.${config.labelKey}`)}</span>
            <div className="flex-1 h-2.5 rounded-full bg-muted overflow-hidden">
              <div className={cn('h-full rounded-full transition-all', config.color)} style={{ width: pct+'%' }} />
            </div>
            <span className="text-[10px] text-muted-foreground w-10 text-right font-mono">{count.toLocaleString(formatLocale())}</span>
          </div>
        );
      })}
    </div>
  );
}

// ================================================================
// Tab 1 · Overview (Bird-Eye Health Dashboard)
// ================================================================

function OverviewTab() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('logs');
  const navigate = useNavigate();
  const seesPlatform = useAuthStore((s) => s.user?.is_superuser === true);
  // Overview is intrinsically org-scoped: several metrics (FailedLoginRecord,
  // SecurityEventRecord) have no site_id column to filter on, so /logs/health
  // returns org-wide data regardless of the selected site. Keep the global site
  // control out of this queryKey so it doesn't imply per-site filtering it
  // can't do (mirrors the security-events / collector approach).
  const read = useQuery({
    queryKey: ['logs-health'],
    queryFn: fetchHealth,
    refetchInterval: 30000,
  });
  const { data: health, isLoading } = read;

  const problem = <ReadProblem read={read} message={t('LogsPage.overview.loadError')} />;
  if (read.isError && !health) return problem;

  if (isLoading || !health) {
    return (
      <div className="flex items-center justify-center py-20 text-muted-foreground">
        <RefreshCw className="h-6 w-6 animate-spin mr-2" /> {t('LogsPage.overview.loading')}
      </div>
    );
  }

  const attentionItems = health.needs_attention || [];
  // The server keeps failed sign-ins and IP blocks from everyone but platform admins and sends 0 or null for them.
  const { failed_logins_24h: failedLogins, active_ip_blocks: ipBlocks } = health;
  const withheld = seesPlatform ? undefined : t('LogsPage.overview.kpi.platformOnly');

  // Route helpers for attention items
  const navForType = (type: string) => {
    switch (type) {
      // These are security events, which only the security page lists.
      case 'security': return '/security';
      case 'error':    return '/logs/all-logs?level=error';
      case 'incident': return '/incidents';
      case 'anomaly':  return '/security';
      default:         return undefined;
    }
  };

  return (
    <div className="space-y-6">
      {problem}
      {/* System Pulse · top KPIs */}
      <div className="grid grid-cols-2 md:grid-cols-3 min-[85rem]:grid-cols-5 gap-3">
        <MetricCard title={t('LogsPage.overview.kpi.events24h')} value={health.total_events_24h} icon={Activity}
          trend={health.event_trend} subtitle={t('LogsPage.overview.kpi.inSevenDays', { count: health.total_events_7d ?? 0 })} />
        <MetricCard title={t('LogsPage.overview.kpi.errors')} value={health.error_count_24h} icon={AlertCircle}
          color="error" trend={health.error_trend} />
        <MetricCard title={t('LogsPage.overview.kpi.warnings')} value={health.warning_count_24h} icon={AlertTriangle} color="warning" />
        <MetricCard title={t('LogsPage.overview.kpi.critical')} value={health.critical_count_24h} icon={Skull}
          color={health.critical_count_24h > 0 ? 'error' : 'muted'} />
        <MetricCard title={t('LogsPage.overview.kpi.successRate')} value={`${formatDecimal(health.success_rate, 1)}%`} icon={Gauge}
          color={health.success_rate >= 99 ? 'success' : health.success_rate >= 95 ? 'warning' : 'error'} />
      </div>

      {/* Quick-nav cards · link to dedicated pages */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <MetricCard title={t('LogsPage.overview.kpi.openIncidents')} value={health.open_incidents} icon={Flame}
          color={health.open_incidents > 0 ? 'error' : 'success'}
          onClick={() => navigate('/incidents')} />
        <MetricCard title={t('LogsPage.overview.kpi.failedLogins24h')} value={withheld ? '-' : failedLogins ?? '-'} subtitle={withheld} icon={Lock}
          color={withheld || failedLogins == null ? 'muted' : failedLogins > 10 ? 'error' : failedLogins > 0 ? 'warning' : 'success'}
          onClick={() => navigate('/security')} />
        <MetricCard title={t('LogsPage.overview.kpi.ipBlocksActive')} value={withheld ? '-' : ipBlocks ?? '-'} subtitle={withheld} icon={Ban}
          color={!withheld && ipBlocks != null && ipBlocks > 0 ? 'warning' : 'muted'}
          onClick={() => navigate('/security')} />
        <MetricCard title={t('LogsPage.overview.kpi.avgResponse')} value={health.avg_response_ms != null ? formatElapsedMs(health.avg_response_ms) : t('LogsPage.common.na')} icon={Zap}
          color="primary" subtitle={health.p95_response_ms ? t('LogsPage.overview.kpi.p95Subtitle', { ms: formatElapsedMs(health.p95_response_ms) }) : undefined} />
      </div>

      {/* 7-Day Trend + Needs Attention */}
      <div className="grid grid-cols-1 lg:grid-cols-5 gap-4">
        <Card className="min-w-0 border-border/50 lg:col-span-3">
          <CardHeader className="pb-2">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <CardTitle className="text-base flex items-center gap-2"><HeartPulse className="h-4 w-4 text-primary" /> {t('LogsPage.overview.activity.title')}</CardTitle>
                <CardDescription>{t('LogsPage.overview.activity.description')}</CardDescription>
              </div>
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <span className="flex items-center gap-1"><span className="w-2.5 h-2.5 rounded bg-primary/30" /> {t('LogsPage.overview.activity.legendTotal')}</span>
                <span className="flex items-center gap-1"><span className="w-2.5 h-2.5 rounded bg-destructive/50" /> {t('LogsPage.overview.activity.legendErrors')}</span>
                <span className="flex items-center gap-1"><span className="w-2.5 h-2.5 rounded bg-warning/30" /> {t('LogsPage.overview.activity.legendWarnings')}</span>
              </div>
            </div>
          </CardHeader>
          <CardContent>
            <DailyChart label={t('LogsPage.overview.activity.title')} data={health.daily_histogram} height={120} />
          </CardContent>
        </Card>

        <Card className="min-w-0 border-border/50 lg:col-span-2">
          <CardHeader className="pb-2">
            <CardTitle className="text-base flex items-center gap-2">
              <Eye className="h-4 w-4 text-warning" />
              {t('LogsPage.overview.attention.title')}
              {attentionItems.length > 0 && (
                <Badge className="bg-destructive/10 text-destructive border-destructive/30 ml-auto" variant="outline">{attentionItems.length}</Badge>
              )}
            </CardTitle>
            <CardDescription>{t('LogsPage.overview.attention.description')}</CardDescription>
          </CardHeader>
          <CardContent className="p-0">
            {attentionItems.length === 0 ? (
              <div className="p-6 text-center text-muted-foreground text-sm">
                <CheckCircle2 className="h-8 w-8 mx-auto mb-2 text-success opacity-50" />
                {t('LogsPage.overview.attention.allClear')}
              </div>
            ) : (
              <div className="max-h-[280px] overflow-y-auto divide-y divide-border/50">
                {attentionItems.map((item, i) => {
                  const typeIcons: Record<string, React.ElementType> = {
                    security: ShieldAlert, error: AlertCircle, anomaly: Fingerprint, incident: Flame,
                  };
                  const TIcon = typeIcons[item.type] || AlertTriangle;
                  const sevColor = SEVERITY_COLORS[item.severity] || '';
                  const dest = navForType(item.type);
                  return (
                    <div key={i}
                      className={cn(PRESSABLE_FOCUS, 'flex items-start gap-3 px-4 py-2.5 hover:bg-muted/30 transition-colors', dest && 'cursor-pointer')}
                      {...(dest ? opensPage(dest, navigate) : {})}
                    >
                      <div className={cn('p-1.5 rounded-lg mt-0.5', sevColor)}>
                        <TIcon className="h-3.5 w-3.5" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-medium break-words">{item.title}</p>
                        <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1">
                          <SeverityBadge severity={item.severity} />
                          <p className="text-[11px] text-muted-foreground">
                            {t(`LogsPage.attentionTypes.${item.type}`, { defaultValue: item.type })} {item.timestamp && isValid(parseISO(item.timestamp)) ? relativeTime(parseISO(item.timestamp), { style: 'long' }) : ''}
                          </p>
                        </div>
                      </div>
                      {dest && <ExternalLink className="h-3.5 w-3.5 text-muted-foreground/50 mt-1 flex-shrink-0" />}
                    </div>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Summary row · performance + system pulse + quick links */}
      <div className="grid md:grid-cols-3 gap-4">
        <Card className="border-border/50">
          <CardHeader className="pb-2">
            <CardTitle className="text-base flex items-center gap-2"><Zap className="h-4 w-4 text-primary" /> {t('LogsPage.overview.performance.title')}</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-sm text-muted-foreground">{t('LogsPage.overview.performance.avgResponse')}</span>
                <span className={cn('text-sm font-medium font-mono', health.avg_response_ms && health.avg_response_ms > 500 ? 'text-warning' : 'text-success')}>
                  {health.avg_response_ms != null ? formatElapsedMs(health.avg_response_ms) : t('LogsPage.common.na')}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-sm text-muted-foreground">{t('LogsPage.overview.performance.p95Response')}</span>
                <span className={cn('text-sm font-medium font-mono', health.p95_response_ms && health.p95_response_ms > 1000 ? 'text-destructive' : 'text-success')}>
                  {health.p95_response_ms != null ? formatElapsedMs(health.p95_response_ms) : t('LogsPage.common.na')}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-sm text-muted-foreground">{t('LogsPage.overview.performance.successRate')}</span>
                <span className={cn('text-sm font-medium', health.success_rate >= 99 ? 'text-success' : health.success_rate >= 95 ? 'text-warning' : 'text-destructive')}>
                  {formatPercent(health.success_rate, 1)}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-sm text-muted-foreground">{t('LogsPage.overview.performance.errorRate')}</span>
                <span className="text-sm font-medium text-muted-foreground">
                  {formatPercent(health.total_events_24h > 0 ? (health.error_count_24h / health.total_events_24h) * 100 : 0, 1)}
                </span>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="border-border/50">
          <CardHeader className="pb-2">
            <CardTitle className="text-base flex items-center gap-2"><Radio className="h-4 w-4 text-primary" /> {t('LogsPage.overview.pulse.title')}</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-sm text-muted-foreground">{t('LogsPage.overview.pulse.events24h')}</span>
                <span className="text-sm font-medium">{(health.total_events_24h ?? 0).toLocaleString(formatLocale())}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-sm text-muted-foreground">{t('LogsPage.overview.pulse.events7d')}</span>
                <span className="text-sm font-medium">{(health.total_events_7d ?? 0).toLocaleString(formatLocale())}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-sm text-muted-foreground">{t('LogsPage.overview.pulse.unresolvedAnomalies')}</span>
                <span className={cn('text-sm font-medium', health.unresolved_anomalies > 0 ? 'text-warning' : 'text-success')}>{health.unresolved_anomalies}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-sm text-muted-foreground">{t('LogsPage.overview.pulse.activeIpBlocks')}</span>
                <span className="text-sm font-medium">{withheld ?? ipBlocks ?? '-'}</span>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="border-border/50">
          <CardHeader className="pb-2">
            <CardTitle className="text-base flex items-center gap-2"><ExternalLink className="h-4 w-4 text-primary" /> {t('LogsPage.overview.quickLinks.title')}</CardTitle>
            <CardDescription>{t('LogsPage.overview.quickLinks.description')}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              {[
                { label: t('LogsPage.overview.quickLinks.securityOps'), icon: Shield, path: '/security', count: (failedLogins ?? 0) + (ipBlocks ?? 0) + health.unresolved_anomalies },
                { label: t('LogsPage.overview.quickLinks.incidentMgmt'), icon: Flame, path: '/incidents', count: health.open_incidents },
                { label: t('LogsPage.overview.quickLinks.alertTriage'), icon: AlertTriangle, path: '/alerts' },
                { label: t('LogsPage.overview.quickLinks.analyticsDashboard'), icon: Activity, path: '/analytics' },
              ].map(link => (
                <Link to={link.path} key={link.path}

                  className="w-full flex items-center gap-3 px-3 py-2 rounded-lg hover:bg-muted/50 transition-colors text-left group"
                >
                  <link.icon className="h-4 w-4 shrink-0 text-muted-foreground group-hover:text-primary transition-colors" />
                  <span className="min-w-0 text-sm flex-1">{link.label}</span>
                  {link.count !== undefined && link.count > 0 && (
                    <Badge variant="outline" className="text-[10px] bg-destructive/10 text-destructive border-destructive/30">{link.count}</Badge>
                  )}
                  <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted-foreground/40 group-hover:text-muted-foreground transition-colors" />
                </Link>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

// ================================================================
// LogEntryRow · expandable log row
// ================================================================

function LogEntryRow({ entry }: { entry: LogEntry }) {
  const { t } = useTranslation('logs');
  const [expanded, setExpanded] = useState(false);

  return (
    <div className={cn('border-b border-border/30 transition-colors', expanded ? 'bg-muted/20' : 'hover:bg-muted/10')}>
      <button
        aria-expanded={expanded}
        // On a phone the message takes its own line under the time, level, source and duration: the row ran up to
        // 33 px past a 390 px screen.
        className="w-full flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2 text-left sm:flex-nowrap"
        onClick={() => setExpanded(!expanded)}
      >
        {expanded ? <ChevronDown className="h-3.5 w-3.5 text-muted-foreground flex-shrink-0" /> : <ChevronRight className="h-3.5 w-3.5 text-muted-foreground flex-shrink-0" />}
        <span className="text-[11px] text-muted-foreground font-mono flex-shrink-0 sm:w-[140px]">
          {entry.timestamp && isValid(parseISO(entry.timestamp)) ? formatDateTime(parseISO(entry.timestamp), 'logStamp') : ''}
        </span>
        <LevelBadge level={entry.level} />
        <SourceBadge source={entry.source} />
        {/* The opened row shows the whole message: a phone has no hover for the title. */}
        <span title={entry.message} className={cn('order-last basis-full pl-6 text-sm min-w-0 sm:order-none sm:basis-0 sm:flex-1 sm:pl-0', expanded ? 'break-words' : 'truncate')}>{entry.message}</span>
        {entry.duration_ms != null && (
          // On a phone it fell alone onto a second line; the opened row has it.
          <span className="hidden text-[10px] text-muted-foreground font-mono flex-shrink-0 sm:inline">{formatElapsedMs(entry.duration_ms)}</span>
        )}
      </button>
      {expanded && (
        <div className="px-4 pb-3 pl-11 space-y-2">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-xs">
            {entry.user_email && (
              <div><span className="text-muted-foreground">{t('LogsPage.entry.user')}</span> <span className="font-medium">{entry.user_email}</span></div>
            )}
            {entry.ip_address && (
              <div><span className="text-muted-foreground">{t('LogsPage.entry.ip')}</span> <span className="font-mono">{entry.ip_address}</span></div>
            )}
            {entry.request_id && (
              <div className="flex items-center gap-1">
                <span className="text-muted-foreground">{t('LogsPage.entry.request')}</span>
                <span title={entry.request_id} className="font-mono text-[10px] truncate max-w-[120px]">{entry.request_id}</span>
                <CopyButton
                  value={entry.request_id}
                  className="h-5 w-5 text-muted-foreground hover:text-foreground data-[copy-state=copied]:text-success data-[copy-state=failed]:text-destructive"
                  aria-label={t('LogsPage.entry.copyRequestId')}
                />
              </div>
            )}
            {entry.device_name && (
              <div><span className="text-muted-foreground">{t('LogsPage.entry.device')}</span> <span className="font-medium">{entry.device_name}</span></div>
            )}
            {entry.site_name && (
              <div><span className="text-muted-foreground">{t('LogsPage.entry.site')}</span> <span className="font-medium">{entry.site_name}</span></div>
            )}
            {entry.duration_ms != null && (
              <div><span className="text-muted-foreground">{t('LogsPage.entry.duration')}</span> <span className="font-mono">{formatElapsedMs(entry.duration_ms)}</span></div>
            )}
          </div>
          {entry.details && Object.keys(entry.details).length > 0 && (
            <div className="bg-muted/50 rounded-lg p-3 font-mono text-[11px] max-h-[200px] overflow-auto">
              <pre className="whitespace-pre-wrap">{JSON.stringify(entry.details, null, 2)}</pre>
            </div>
          )}
          {entry.stack_trace && (
            <div className="bg-destructive/5 border border-destructive/20 rounded-lg p-3 font-mono text-[11px] text-destructive max-h-[150px] overflow-auto">
              <pre className="whitespace-pre-wrap">{entry.stack_trace}</pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ================================================================
// Tab 2 · All Logs (Unified Stream)
// ================================================================

/** An active filter with a button that removes it. */
function FilterChip({ label, onRemove }: { label: string; onRemove: () => void }) {
  const { t } = useTranslation('logs');
  return (
    <Badge variant="outline" className="gap-1 pr-0.5 text-[10px]">
      {label}
      <button
        type="button"
        onClick={onRemove}
        aria-label={t('LogsPage.allLogs.filters.remove', { filter: label })}
        className="rounded-sm p-1 hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        <X className="h-3 w-3" />
      </button>
    </Badge>
  );
}

function AllLogsTab({ initialLevel, initialSource, initialSearch }: {
  initialLevel?: string | null;
  initialSource?: string | null;
  initialSearch?: string | null;
}) {
  const { t } = useTranslation(['logs', 'common']);
  const { toast } = useToast();
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const [search, setSearch] = useState(initialSearch || '');
  const [levelFilter, setLevelFilter] = useState<string | null>(initialLevel || null);
  const [sourceFilter, setSourceFilter] = useState<string | null>(initialSource || null);
  const [timeRange, setTimeRange] = useRememberedState<string>('timeRange', '24h');
  const [page, setPage] = useRememberedState<number>('page', 1);
  const [liveMode, setLiveMode] = useState(false);
  const [exporting, setExporting] = useState<string | null>(null);

  const filterName = (names: Record<string, { labelKey: string }>, key: string) =>
    names[key] ? t(`LogsPage.${names[key].labelKey}`) : key;

  const hours = TIME_RANGES.find(t => t.value === timeRange)?.hours || 24;
  const startDate = useMemo(() => {
    const d = new Date();
    d.setHours(d.getHours() - hours);
    return d.toISOString();
  }, [hours]);

  const logsKey = ['logs-list', page, levelFilter, sourceFilter, search, startDate, { siteId: selectedSiteId }];
  const logsRead = useQuery({
    queryKey: logsKey,
    placeholderData: keepWhilePaging(logsKey, 1),
    queryFn: () => fetchLogs({
      page, per_page: 50,
      level: levelFilter || undefined,
      source: sourceFilter || undefined,
      search: search || undefined,
      start_date: startDate,
      site_id: selectedSiteId || undefined,
    }),
    refetchInterval: liveMode ? 5000 : false,
  });
  const { data: logs, isLoading: logsLoading, isError: logsError, isPlaceholderData: logsWait } = logsRead;
  const [shownPage, logsList] = usePageTurn(page, logsWait);

  const { data: stats } = useQuery({
    queryKey: ['logs-stats', hours, { siteId: selectedSiteId }],
    queryFn: () => fetchStats(hours, selectedSiteId || undefined),
    refetchInterval: liveMode ? 10000 : false,
  });
  const days = dayBars(stats?.by_hour);
  const activity = days ? 'eachDay' : hoursInOrder(stats?.by_hour) ? 'eachHour' : 'hourlyActivity';

  useFirstPageOf([selectedSiteId, levelFilter, search].join('|'), () => setPage(1));
  // A shorter time range, or a page remembered for a longer log, read "No log entries found".
  useStepBack(page, logs?.pages, setPage);

  const handleExport = useCallback(async (fmt: string) => {
    // Mirror the same filter shape the log list sends, so the export
    // honours the active level/source/search/time-range selections.
    const sp = new URLSearchParams();
    if (levelFilter)  sp.set('level', levelFilter);
    if (sourceFilter) sp.set('source', sourceFilter);
    if (search)       sp.set('search', search);
    if (startDate)    sp.set('start_date', startDate);
    if (selectedSiteId) sp.set('site_id', selectedSiteId);

    setExporting(fmt);
    try {
      const resp = await api.get('/logs/export/'+fmt+'?'+sp.toString(), { responseType: 'blob' });
      const matching = logs?.total ?? 0;
      const early = resp.headers['x-export-truncated'] === 'true';
      const rows = early || matching > EXPORT_MAX_ROWS ? await exportedRows(resp.data, fmt) : 0;
      const isCut = early || rows === EXPORT_MAX_ROWS;
      const base = `freesdn-logs-${localDate()}`;
      const name = `${isCut ? cutFileName(base, rows, matching > rows ? matching : 'more') : base}.${fmt}`;
      if (fmt === 'csv') await saveServerCsv(name, resp.data);
      else saveFile(name, resp.data);
      if (early) {
        toast({ title: t('LogsPage.allLogs.exportCut.early'), description: t('LogsPage.allLogs.exportCut.earlyDescription') });
      } else if (isCut) {
        toast({
          title: t('LogsPage.allLogs.exportCut.title', {
            max: EXPORT_MAX_ROWS.toLocaleString(formatLocale()), total: matching.toLocaleString(formatLocale()),
          }),
          description: t('LogsPage.allLogs.exportCut.description'),
        });
      } else {
        toast({ title: t('common:exportDone') });
      }
    } catch (err) {
      const detail = getApiErrorMessage(err, t('LogsPage.allLogs.loadError'));
      toast({
        title: t('common:error'),
        description: detail,
        variant: 'destructive',
      });
    } finally {
      setExporting(null);
    }
  }, [levelFilter, sourceFilter, search, startDate, selectedSiteId, logs?.total, toast, t]);

  return (
    <div className="space-y-4">
      <ReadProblem read={logsRead} message={t('LogsPage.allLogs.loadError')} />

      {/* Stats row */}
      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-3 min-[85rem]:grid-cols-5 gap-3">
          <MetricCard title={t('LogsPage.allLogs.stats.totalEvents')} value={stats.total} icon={Activity} />
          <MetricCard title={t('LogsPage.allLogs.stats.errors')} value={(stats.by_level?.error || 0) + (stats.by_level?.critical || 0)}
            icon={AlertCircle} color="error" />
          <MetricCard title={t('LogsPage.allLogs.stats.warnings')} value={stats.by_level?.warning || 0}
            icon={AlertTriangle} color="warning" />
          <MetricCard title={t('LogsPage.allLogs.stats.errorRate')} value={`${formatDecimal(stats.error_rate, 1)}%`}
            icon={TrendingUp} color={stats.error_rate > 5 ? 'error' : stats.error_rate > 1 ? 'warning' : 'success'} />
          <MetricCard title={t('LogsPage.allLogs.stats.avgResponse')} value={stats.avg_duration_ms != null ? formatElapsedMs(stats.avg_duration_ms) : t('LogsPage.common.na')}
            icon={Zap} color="primary" />
        </div>
      )}

      {/* Charts row */}
      {stats && (
        <div className="grid md:grid-cols-3 gap-4">
          <Card className="border-border/50 md:col-span-2">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm">{t(`LogsPage.allLogs.charts.${activity}`)}</CardTitle>
              <CardDescription className="text-xs">{t(`LogsPage.allLogs.charts.${activity === 'hourlyActivity' ? 'hourlyHelp' : `${activity}Help`}`)}</CardDescription>
            </CardHeader>
            <CardContent>
              <ActivityChart label={t(`LogsPage.allLogs.charts.${activity}`)} data={days ?? (stats.by_hour ?? []).map((bar) => ({ ...bar, label: hourLabel(bar) }))} height={60} />
            </CardContent>
          </Card>
          <Card className="border-border/50">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm">{t('LogsPage.allLogs.charts.levelDistribution')}</CardTitle>
            </CardHeader>
            <CardContent>
              <LevelDistribution data={stats.by_level} />
            </CardContent>
          </Card>
        </div>
      )}

      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex-1 min-w-[200px] max-w-sm">
          <SearchBar value={search} onChange={setSearch} placeholder={t('LogsPage.allLogs.searchPlaceholder')} resultCount={logsError && !logs ? undefined : logs?.total ?? 0} resultsPending={logsLoading} />
        </div>

        {/* Level filter (wraps: the six Spanish names ran past a phone screen) */}
        <div className="flex flex-wrap gap-1">
          {Object.entries(LOG_LEVELS).map(([key, cfg]) => (
            <button key={key} type="button" aria-pressed={levelFilter === key}
              onClick={() => setLevelFilter(levelFilter === key ? null : key)}
              className={cn(
                'px-2 py-1 rounded text-[10px] font-medium transition-colors border',
                levelFilter === key
                  ? cn(cfg.bgLight, cfg.textColor, 'border-current')
                  : 'border-transparent text-muted-foreground hover:bg-muted'
              )}
            >
              {t(`LogsPage.${cfg.labelKey}`)}
            </button>
          ))}
        </div>

        {/* Source filter */}
        <select
          aria-label={t('common:filterLabels.source')}
          value={sourceFilter || ''}
          onChange={(e) => { setSourceFilter(e.target.value || null); setPage(1); }}
          className="h-8 px-2 rounded border border-border bg-background text-xs"
        >
          <option value="">{t('LogsPage.allLogs.allSources')}</option>
          {Object.entries(LOG_SOURCES).map(([key, cfg]) => (
            <option key={key} value={key}>{t(`LogsPage.${cfg.labelKey}`)}</option>
          ))}
        </select>

        {/* Time range */}
        <select
          aria-label={t('common:filterLabels.timeRange')}
          value={timeRange}
          onChange={(e) => { setTimeRange(e.target.value); setPage(1); }}
          className="h-8 px-2 rounded border border-border bg-background text-xs"
        >
          {TIME_RANGES.map(tr => (
            <option key={tr.value} value={tr.value}>{t(`LogsPage.${tr.labelKey}`)}</option>
          ))}
        </select>

        {/* Live mode */}
        <Button aria-pressed={liveMode} variant={liveMode ? 'default' : 'outline'} size="sm" className="h-8 gap-1 text-xs"
          onClick={() => setLiveMode(!liveMode)}
        >
          {liveMode ? <><Pause className="h-3 w-3" /> {t('LogsPage.allLogs.live')}</> : <><Play className="h-3 w-3" /> {t('LogsPage.allLogs.live')}</>}
        </Button>

        {/* Export */}
        <div className="flex gap-1">
          <Button variant="outline" size="sm" className="h-8 gap-1 text-xs" disabled={exporting !== null}
            onClick={() => handleExport('json')}>
            {exporting === 'json' ? <RefreshCw className="h-3 w-3 animate-spin" /> : <Download className="h-3 w-3" />} {t('LogsPage.allLogs.exportJson')}
          </Button>
          <Button variant="outline" size="sm" className="h-8 gap-1 text-xs" disabled={exporting !== null}
            onClick={() => handleExport('csv')}>
            {exporting === 'csv' ? <RefreshCw className="h-3 w-3 animate-spin" /> : <Download className="h-3 w-3" />} {t('LogsPage.allLogs.exportCsv')}
          </Button>
        </div>
      </div>

      {/* Active filters */}
      {(levelFilter || sourceFilter || search) && (
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="text-muted-foreground">{t('LogsPage.allLogs.filters.label')}</span>
          {levelFilter && (
            <FilterChip label={t('LogsPage.allLogs.filters.level', { value: filterName(LOG_LEVELS, levelFilter) })} onRemove={() => setLevelFilter(null)} />
          )}
          {sourceFilter && (
            <FilterChip label={t('LogsPage.allLogs.filters.source', { value: filterName(LOG_SOURCES, sourceFilter) })} onRemove={() => { setSourceFilter(null); setPage(1); }} />
          )}
          {search && (
            <FilterChip label={t('LogsPage.allLogs.filters.search', { value: search })} onRemove={() => setSearch('')} />
          )}
          <button className="text-muted-foreground hover:text-foreground text-[10px] underline"
            onClick={() => { setLevelFilter(null); setSourceFilter(null); setSearch(''); setPage(1); }}>
            {t('LogsPage.allLogs.filters.clearAll')}
          </button>
        </div>
      )}

      {/* Log list */}
      <Card ref={logsList} className="border-border/50 overflow-hidden">
        {logsLoading ? (
          <div className="flex items-center justify-center py-12 text-muted-foreground">
            <RefreshCw className="h-5 w-5 animate-spin mr-2" /> {t('LogsPage.allLogs.loading')}
          </div>
        ) : !logs?.items?.length && logsError ? (
          // The error above says the read failed; "No log entries found" would say the log is empty.
          null
        ) : !logs?.items?.length ? (
          <div className="flex flex-col items-center justify-center py-16 text-muted-foreground">
            <ScrollText className="h-10 w-10 mb-3 opacity-30" />
            <p className="text-sm">{t('LogsPage.allLogs.empty.title')}</p>
            <p className="text-xs mt-1">{t('LogsPage.allLogs.empty.description')}</p>
          </div>
        ) : (
          <>
            <div key={shownPage} className={cn('max-h-[600px] overflow-y-auto', logsWait && WAITING_ROWS)} aria-busy={logsWait || undefined}>
              {logs.items.map(entry => (
                <LogEntryRow key={entry.id} entry={entry} />
              ))}
            </div>
            {/* Pagination */}
            {logs.pages > 1 && (
              <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-t border-border/50 bg-muted/20">
                <span className="text-xs text-muted-foreground">
                  {t('LogsPage.allLogs.pagination.showing', { count: logs.total, from: ((shownPage-1)*50)+1, to: Math.min(shownPage*50, logs.total), total: logs.total.toLocaleString(formatLocale()) })}
                </span>
                <div className="flex items-center gap-1">
                  <Button turnsPage variant="outline" size="sm" className="h-7 text-xs" disabled={shownPage <= 1} busy={logsWait}
                    onClick={() => setPage(page - 1)}>{t('LogsPage.allLogs.pagination.previous')}</Button>
                  <span className="whitespace-nowrap text-xs text-muted-foreground px-2">{t('LogsPage.allLogs.pagination.pageOf', { page: shownPage, pages: logs.pages })}</span>
                  <Button turnsPage variant="outline" size="sm" className="h-7 text-xs" disabled={shownPage >= logs.pages} busy={logsWait}
                    onClick={() => setPage(page + 1)}>{t('LogsPage.allLogs.pagination.next')}</Button>
                </div>
              </div>
            )}
          </>
        )}
      </Card>
    </div>
  );
}

// ================================================================
// Main LogsPage Component
// ================================================================

const LOG_TABS = ['overview', 'all-logs'] as const;

export default function LogsPage() {
  const { t } = useTranslation('logs');
  const navigate = useNavigate();
  const { tab: urlTab } = useParams<{ tab?: string }>();
  const [searchParams] = useSearchParams();

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const activeTab = LOG_TABS.includes(urlTab as any) ? urlTab! : 'overview';
  const setActiveTab = (v: string) =>
    navigate(v === 'overview' ? '/logs' : `/logs/${v}`, { replace: true });

  // Deep-link query params for the All Logs tab
  const qLevel  = searchParams.get('level');
  const qSource = searchParams.get('source');
  const qSearch = searchParams.get('search');

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('LogsPage.header.title')}
        subtitle={t('LogsPage.header.subtitle')}
        icon={ScrollText}
      />

      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="overview" className="gap-1.5">
            <LayoutDashboard className="h-4 w-4" />
            {t('LogsPage.tabs.overview')}
          </TabsTrigger>
          <TabsTrigger value="all-logs" className="gap-1.5">
            <List className="h-4 w-4" />
            {t('LogsPage.tabs.allLogs')}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="overview" className="mt-4">
          <OverviewTab />
        </TabsContent>

        <TabsContent value="all-logs" className="mt-4">
          <AllLogsTab
            initialLevel={qLevel}
            initialSource={qSource}
            initialSearch={qSearch}
          />
        </TabsContent>
      </Tabs>
    </div>
  );
}
