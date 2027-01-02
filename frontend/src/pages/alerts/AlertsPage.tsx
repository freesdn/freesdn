// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Unified Alerts Console
 * ======================================
 *
 * Enterprise-grade alert management page aggregating three sources:
 *   1. Alert Rule engine alerts  (AlertInstance)
 *   2. Correlation engine incidents (Incident)
 *   3. Security audit events  (SecurityEvent)
 *
 * Features:
 *   - Deep-link tabs: /alerts, /alerts/rules, /alerts/incidents, /alerts/security
 *   - Full-width search bar
 *   - Severity & status filters
 *   - Bulk actions: acknowledge, resolve, suppress
 *   - Mark all as read (clears sidebar badge)
 *   - Detail dialog with source-specific panels
 *   - Connected to Alert Rules engine (/alert-rules)
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { useState, useMemo, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import {
  Bell,
  AlertCircle,
  CheckCircle,
  Shield,
  ShieldAlert,
  Search,
  Eye,
  Check,
  Zap,
  Play,
  Layers,
  Siren,
  BellOff,
  CheckSquare,
  Settings,
  ArrowRight,
} from 'lucide-react';
import { isValid } from 'date-fns';
import { AlertSubject } from '@/components/alerts/AlertSubject';
import { StillToSettleNote } from '@/components/alerts/StillToSettleNote';
import { canResolveAlert, mayResolveAlert, shownAlertStatus } from '@/components/alerts/settling';
import { useMayWrite, useMayWriteAt, useSiteLimited } from '@/components/auth/writeAccess';
import { PageHeader } from '@/components/layout';
import { DataTable, type DataTableColumn, type SelectionInfo } from '@/components/ui/data-table';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { StatusBadge, type StatusVariant } from '@/components/ui/status-indicator';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { Skeleton } from '@/components/ui/skeleton';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Tabs, TabsContent, TabsList, TabsTrigger, TabCount } from '@/components/ui/tabs';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Label } from '@/components/ui/label';
import { DisabledReason } from '@/components/ui/disabled-reason';
import { EmptyState, ErrorState, InlineErrorBanner } from '@/components/ui/empty-state';
import {
  api,
  alertRulesApi,
  correlationApi,
  notificationApi,
  type AlertInstance,
  type AlertRuleStats,
  type Incident,
  type IncidentEvent,
  type CorrelationStats,
} from '@/lib/api';
import { useAlertBadgeStore } from '@/stores/alertBadgeStore';
import { useAuthStore } from '@/stores/authStore';
import { ListCapNote } from '@/components/ui/list-cap-note';
import { AssigneeName } from '@/pages/enterprise/components/AssigneeName';
import { severityRank } from '@/pages/enterprise/components/severityRank';
import { useBulkRun } from '@/hooks/useBulkRun';
import { useToast } from '@/hooks/use-toast';
import { forgetAlertLists, forgetIncidentLists } from '@/lib/api/alertLists';
import { getApiErrorMessage } from '@/lib/api/errors';
import { relativeTime } from '@/lib/relativeTime';
import { securityEventText, humanizeValue } from '@/lib/statusText';
import { PRESSABLE_FOCUS, opensPage } from '@/lib/pressable';
import { cn } from '@/lib/utils';
import { formatDateTime, formatLocale } from '@/lib/formatLocale';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { useRememberedState } from '@/hooks/useRememberedState';
import { ObjectView } from '@/components/object-view/ObjectView';

// ─── Types ──────────────────────────────────────────────────────────────

interface SecurityEvent {
  id: string;
  timestamp: string;
  event_type: string;
  user_id?: string;
  user_email?: string;
  ip_address?: string;
  success: boolean;
  risk_score: number;
  details: Record<string, any>;
}

/** Unified alert row that normalizes across all three sources */
interface UnifiedAlert {
  id: string;
  source: 'rule' | 'incident' | 'security';
  severity: string;
  title: string;
  description: string;
  status: string;
  timestamp: string;
  raw: AlertInstance | Incident | SecurityEvent;
}

// ─── API helpers ────────────────────────────────────────────────────────

const securityApi = {
  getAll: (params?: any) => api.get('/audit/security', { params }),
  // NOTE: there is no backend route to review/acknowledge a security event yet.
  // SecurityEventRecord HAS the reviewed/reviewed_by/reviewed_at fields, but a
  // properly-scoped endpoint isn't implemented (it's a global, no-org_id table,
  // needs careful authz). The UI disables the action instead of firing a 404.
  // TODO(post-launch): PATCH /audit/security/{id}/review (super_admin).
};

// ─── Display helpers ────────────────────────────────────────────────────
// Map domain values to StatusBadge tone variants · themes correctly in light/dark.

const SEVERITY_VARIANT: Record<string, StatusVariant> = {
  critical: 'severity_critical',
  high: 'severity_high',
  medium: 'severity_medium',
  warning: 'warning',
  low: 'severity_low',
  info: 'info',
};

const STATUS_VARIANT: Record<string, StatusVariant> = {
  firing: 'error',
  acknowledged: 'warning',
  resolved: 'success',
  suppressed: 'neutral',
  open: 'error',
  investigating: 'warning',
  mitigating: 'warning',
  closed: 'neutral',
  failed: 'error',
  success: 'success',
  still_to_settle: 'warning',
};

// Statuses come from three vocabularies (rule alerts, incidents, security
// events) and were printed raw and untranslated ("firing", "success").
function statusLabel(t: TFunction, status: string): string {
  return t(`AlertsPage.status.${status}`, { defaultValue: humanizeEventType(status) });
}

const SOURCE_LABELS: Record<string, { labelKey: string; variant: StatusVariant }> = {
  rule:     { labelKey: 'sources.rule',     variant: 'info' },
  incident: { labelKey: 'sources.incident', variant: 'info' },
  security: { labelKey: 'sources.security', variant: 'error' },
};

// ─── Normalizers ────────────────────────────────────────────────────────

function normalizeAlertInstance(a: AlertInstance): UnifiedAlert {
  return {
    id: `rule:${a.id}`,
    source: 'rule',
    severity: a.severity,
    title: a.title,
    description: a.message,
    status: shownAlertStatus(a),
    timestamp: a.fired_at,
    raw: a,
  };
}

function normalizeIncident(i: Incident, t: TFunction): UnifiedAlert {
  return {
    id: `incident:${i.id}`,
    source: 'incident',
    severity: i.severity,
    title: i.title,
    description: i.description || t('AlertsPage.incidentRow.fallbackDescription', { count: i.event_count }),
    status: i.status,
    timestamp: i.opened_at,
    raw: i,
  };
}

// An event type with no curated label used to be shown raw ("permission_change",
// "data_export") as the alert title.
function humanizeEventType(eventType: string): string {
  return eventType ? humanizeValue(eventType) : '';
}

function normalizeSecurityEvent(e: SecurityEvent, t: TFunction): UnifiedAlert {
  const severity = e.risk_score >= 80 ? 'critical' : e.risk_score >= 60 ? 'high' : e.risk_score >= 30 ? 'medium' : 'low';
  return {
    id: `security:${e.id}`,
    source: 'security',
    severity,
    title: securityEventText(t, e.event_type),
    description: t('AlertsPage.securityRow.description', {
      user: e.user_email || t('AlertsPage.securityRow.unknownUser'),
      ip: e.ip_address || t('AlertsPage.securityRow.unknownIp'),
      risk: e.risk_score,
    }),
    status: e.success ? 'success' : 'failed',
    timestamp: e.timestamp,
    raw: e,
  };
}

// ─── Helpers ────────────────────────────────────────────────────────────

function isActiveStatus(status: string) {
  return ['firing', 'open', 'investigating', 'mitigating', 'failed', 'still_to_settle'].includes(status);
}

const ALERT_TABS = ['all', 'rules', 'incidents', 'security'] as const;
type AlertTab = (typeof ALERT_TABS)[number];

/** The most rows the alert, incident and security lists give at once. */
const LIST_LIMIT = 200;

function tabToPath(tab: AlertTab) {
  return tab === 'all' ? '/alerts' : `/alerts/${tab}`;
}

// ═════════════════════════════════════════════════════════════════════════
//  AlertsPage
// ═════════════════════════════════════════════════════════════════════════

export default function AlertsPage() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('alerts');
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const { tab: urlTab } = useParams<{ tab?: string }>();
  const markAllReviewed = useAlertBadgeStore((s) => s.markAllReviewed);
  const { toast } = useToast();

  // Deep-link tab from URL path
  // GET /audit/security answers only an organization administrator; for anyone else it is a 403, not a failure.
  const maySeeSecurity = useAuthStore((s) => !!(s.user?.is_org_admin || s.user?.is_superuser));
  const tabs = ALERT_TABS.filter((tab) => tab !== 'security' || maySeeSecurity);
  const activeTab: AlertTab = tabs.includes(urlTab as AlertTab) ? (urlTab as AlertTab) : 'all';
  const setActiveTab = (t: string) => {
    navigate(tabToPath(t as AlertTab), { replace: true });
  };

  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useRememberedState<string>('severityFilter', 'all');
  const [statusFilter, setStatusFilter] = useRememberedState<string>('statusFilter', 'all');
  const [selectedUnified, setSelectedUnified] = useState<UnifiedAlert | null>(null);

  // Bulk selection
  const [selectedAlerts, setSelectedAlerts] = useState<UnifiedAlert[]>([]);
  const [selectionInfo, setSelectionInfo] = useState<SelectionInfo<UnifiedAlert> | null>(null);

  const handleSelectionChange = useCallback((rows: UnifiedAlert[], info?: SelectionInfo<UnifiedAlert>) => {
    setSelectedAlerts(rows);
    setSelectionInfo(info || null);
  }, []);

  // ── Site Context ──
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // The server's own rules: one for alerts (alert_rules.py), one for incidents (correlation.py). Marking all as read
  // is for every account, so there is no view-only note.
  const mayChangeAlerts = useMayWrite('alert:update');
  const mayChangeIncidents = useMayWrite('event:write');
  const siteLimited = useSiteLimited();
  // Each one takes "write" at its own site as well.
  const mayWriteAt = useMayWriteAt();
  const mayChange = (a: UnifiedAlert) =>
    (a.source === 'rule'
      ? mayResolveAlert(a.raw as AlertInstance, mayWriteAt)
      : mayWriteAt(a.source === 'incident' ? 'event:write' : 'alert:update', 'site_id' in a.raw ? a.raw.site_id : null));
  const refusedSelection = selectedAlerts.some((a) => a.source !== 'security' && !mayChange(a));

  // ── Data Queries ──

  const alertRuleStatsQuery = useQuery({
    queryKey: ['alert-rules-stats', { siteId: selectedSiteId }],
    queryFn: async () => (await alertRulesApi.getStats(selectedSiteId ? { site_id: selectedSiteId } : {})).data,
    staleTime: 30_000,
    refetchInterval: 60_000,
  });

  const alertInstancesQuery = useQuery({
    queryKey: ['alert-instances-all', { siteId: selectedSiteId }],
    queryFn: async () => {
      const site = selectedSiteId ? { site_id: selectedSiteId } : {};
      // The list holds the newest alerts, whatever their state: one that has been firing for long would drop out of
      // it, so the firing ones are read on their own too.
      const [newest, firing] = await Promise.all([
        alertRulesApi.listAlerts({ limit: LIST_LIMIT, ...site }),
        alertRulesApi.listAlerts({ limit: LIST_LIMIT, status: 'firing', ...site }),
      ]);
      const seen = new Set(newest.data.alerts.map((a) => a.id));
      return {
        alerts: [...newest.data.alerts, ...firing.data.alerts.filter((a) => !seen.has(a.id))],
        total: newest.data.total,
        firingCut: firing.data.total > firing.data.alerts.length,
      };
    },
    staleTime: 15_000,
    refetchInterval: 30_000,
  });

  const correlationStatsQuery = useQuery({
    queryKey: ['correlation-stats', { siteId: selectedSiteId }],
    queryFn: async () => (await correlationApi.getStats(selectedSiteId ? { site_id: selectedSiteId } : {})).data,
    staleTime: 30_000,
    refetchInterval: 60_000,
  });

  const incidentsQuery = useQuery({
    queryKey: ['incidents-all', { siteId: selectedSiteId }],
    queryFn: async () => (await correlationApi.listIncidents({ limit: LIST_LIMIT, ...(selectedSiteId ? { site_id: selectedSiteId } : {}) })).data,
    staleTime: 15_000,
    refetchInterval: 30_000,
  });

  const securityQuery = useQuery({
    queryKey: ['security-events', { siteId: selectedSiteId }],
    queryFn: async () => {
      const res = await securityApi.getAll({ page: 1, per_page: LIST_LIMIT });
      return res.data;
    },
    enabled: maySeeSecurity,
    staleTime: 30_000,
    refetchInterval: 60_000,
  });

  const incidentEventsQuery = useQuery({
    queryKey: ['incident-events', selectedUnified?.source === 'incident' ? (selectedUnified.raw as Incident).id : null],
    queryFn: async () => (await correlationApi.getIncidentEvents((selectedUnified!.raw as Incident).id)).data,
    enabled: selectedUnified?.source === 'incident',
    // Its list polls: the alerts of the open incident were kept for 5 minutes beside a count that went up.
    staleTime: 0,
    refetchInterval: 30_000,
  });

  // ── Mutations ──

  const bulkRun = useBulkRun();
  const acknowledgeAlertMutation = useMutation({
    mutationFn: (id: string) => alertRulesApi.acknowledgeAlert(id),
    onSuccess: () => {
      forgetAlertLists(queryClient);
    },
    onError: (err: any) => {
      toast({ title: t('AlertsPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertsPage.toast.operationFailed')), variant: "destructive" });
    },
  });

  const resolveAlertMutation = useMutation({
    mutationFn: (id: string) => alertRulesApi.resolveAlert(id),
    onSuccess: (res) => {
      forgetAlertLists(queryClient);
      if (res.data?.still_to_settle) toast({ title: statusLabel(t, 'still_to_settle'), description: t('AlertsPage.detail.stillToSettle') });
    },
    onError: (err: any) => {
      toast({ title: t('AlertsPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertsPage.toast.operationFailed')), variant: "destructive" });
    },
  });

  const suppressAlertMutation = useMutation({
    mutationFn: ({ id, minutes, reason }: { id: string; minutes: number; reason?: string }) =>
      alertRulesApi.suppressAlert(id, { suppress_minutes: minutes, reason }),
    onSuccess: () => {
      forgetAlertLists(queryClient);
    },
    onError: (err: any) => {
      toast({ title: t('AlertsPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertsPage.toast.operationFailed')), variant: "destructive" });
    },
  });

  const evaluateMutation = useMutation({
    mutationFn: () => alertRulesApi.triggerEvaluation(),
    onSuccess: (res) => {
      const done = (res.data ?? {}) as { rules_evaluated?: number; alerts_fired?: number };
      toast({
        title: t('AlertsPage.toast.evaluatedTitle'),
        description: [
          t('AlertsPage.toast.rulesChecked', { count: done.rules_evaluated ?? 0 }),
          t('AlertsPage.toast.alertsFired', { count: done.alerts_fired ?? 0 }),
        ].join(' · '),
      });
      forgetAlertLists(queryClient);
    },
    onError: (err: any) => {
      toast({ title: t('AlertsPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertsPage.toast.operationFailed')), variant: "destructive" });
    },
  });

  const updateIncidentMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<Incident> }) =>
      correlationApi.updateIncident(id, data),
    onSuccess: () => {
      forgetIncidentLists(queryClient);
    },
    onError: (err: any) => {
      toast({ title: t('AlertsPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertsPage.toast.operationFailed')), variant: "destructive" });
    },
  });

  const triggerCorrelationMutation = useMutation({
    mutationFn: () => correlationApi.trigger({}),
    onSuccess: (res) => {
      const done = (res.data ?? {}) as { incidents_created?: number; incidents_updated?: number };
      toast({
        title: t('AlertsPage.toast.correlatedTitle'),
        description: [
          t('AlertsPage.toast.incidentsCreated', { count: done.incidents_created ?? 0 }),
          t('AlertsPage.toast.incidentsUpdated', { count: done.incidents_updated ?? 0 }),
        ].join(' · '),
      });
      forgetIncidentLists(queryClient);
    },
    onError: (err: any) => {
      toast({ title: t('AlertsPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertsPage.toast.operationFailed')), variant: "destructive" });
    },
  });

  const markAllReadMutation = useMutation({
    mutationFn: () => notificationApi.markAllAsRead(),
    onSuccess: () => {
      markAllReviewed();
      forgetAlertLists(queryClient);
      forgetIncidentLists(queryClient);
      queryClient.invalidateQueries({ queryKey: ['security-events'] });
    },
    onError: (err: any) => {
      toast({ title: t('AlertsPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertsPage.toast.operationFailed')), variant: "destructive" });
    },
  });

  // ── Extracted data ──

  const ruleStats: AlertRuleStats | null = alertRuleStatsQuery.data || null;
  const correlationStats: CorrelationStats | null = correlationStatsQuery.data || null;

  // ── Build unified list ──

  const unifiedAlerts: UnifiedAlert[] = useMemo(() => {
    const alertInstances: AlertInstance[] = alertInstancesQuery.data?.alerts ?? [];
    const incidents: Incident[] = incidentsQuery.data?.incidents ?? [];
    const securityEvents: SecurityEvent[] = (Array.isArray(securityQuery.data) ? securityQuery.data : securityQuery.data?.items ?? []) as SecurityEvent[];

    const all: UnifiedAlert[] = [
      ...alertInstances.map(normalizeAlertInstance),
      ...incidents.map((i) => normalizeIncident(i, t)),
      ...securityEvents.map((e) => normalizeSecurityEvent(e, t)),
    ];
    all.sort((a, b) => {
      const bySeverity = severityRank(b.severity) - severityRank(a.severity);
      if (bySeverity !== 0) return bySeverity;
      return new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime();
    });
    return all;
  }, [alertInstancesQuery.data?.alerts, incidentsQuery.data?.incidents, securityQuery.data, t]);

  // An alert ends by itself: the open details follow the list, not the row as it was when it was opened.
  const openUnified = selectedUnified && (unifiedAlerts.find((a) => a.id === selectedUnified.id) ?? selectedUnified);

  // ── Filters ──

  function filterAlerts(list: UnifiedAlert[]): UnifiedAlert[] {
    return list.filter((a) => {
      if (severityFilter !== 'all') {
        const sev = a.severity;
        if (severityFilter === 'warning') {
          if (sev !== 'warning' && sev !== 'medium') return false;
        } else if (sev !== severityFilter) return false;
      }
      if (statusFilter === 'active' && !isActiveStatus(a.status)) return false;
      // Neither active nor resolved: only "All statuses" showed them.
      if (statusFilter === 'acknowledged' && a.status !== 'acknowledged') return false;
      if (statusFilter === 'resolved' && !['resolved', 'closed', 'suppressed', 'success'].includes(a.status)) return false;
      if (search) {
        const q = search.toLowerCase();
        return (
          a.title.toLowerCase().includes(q) ||
          a.description.toLowerCase().includes(q) ||
          t(`AlertsPage.${SOURCE_LABELS[a.source].labelKey}`).toLowerCase().includes(q)
        );
      }
      return true;
    });
  }

  const tabData: Record<AlertTab, UnifiedAlert[]> = {
    all: filterAlerts(unifiedAlerts),
    rules: filterAlerts(unifiedAlerts.filter((a) => a.source === 'rule')),
    incidents: filterAlerts(unifiedAlerts.filter((a) => a.source === 'incident')),
    security: filterAlerts(unifiedAlerts.filter((a) => a.source === 'security')),
  };

  // ── Stats ──

  const firingRuleAlerts = ruleStats?.firing_alerts || 0;
  const openIncidents = correlationStats?.open_incidents || 0;
  const failedSecurity = ((Array.isArray(securityQuery.data) ? securityQuery.data : securityQuery.data?.items ?? []) as SecurityEvent[]).filter((e) => !e.success).length;

  // What each list holds of what the server has: the search and the counts cover only the rows read.
  const listed = {
    rules: { shown: alertInstancesQuery.data?.alerts.length ?? 0, total: alertInstancesQuery.data?.total ?? 0 },
    incidents: { shown: incidentsQuery.data?.incidents?.length ?? 0, total: incidentsQuery.data?.total ?? 0 },
    security: {
      shown: (Array.isArray(securityQuery.data) ? securityQuery.data : securityQuery.data?.items ?? []).length as number,
      total: Number(securityQuery.data?.total ?? 0),
    },
  };
  // The rows read are not all: 200 of 5,001 firing alerts were counted as "209 active". The server has the count of
  // the firing ones; what no list and no count covers makes the figure an "at least".
  const active = unifiedAlerts.filter((a) => isActiveStatus(a.status));
  const countActive = (rows: UnifiedAlert[], firing: number | undefined) => {
    const read = rows.filter((a) => a.source === 'rule' && a.status === 'firing').length;
    return rows.length + (alertInstancesQuery.data?.firingCut ? Math.max(0, (firing ?? 0) - read) : 0);
  };
  const totalActive = countActive(active, ruleStats?.firing_alerts);
  const totalCritical = countActive(active.filter((a) => a.severity === 'critical'), ruleStats?.critical_firing);
  const securityCut = listed.security.total > listed.security.shown;
  const moreActive = securityCut || listed.incidents.total > listed.incidents.shown || (!!alertInstancesQuery.data?.firingCut && !ruleStats);
  const atLeast = (cut: boolean, n: number) => (cut ? `${n.toLocaleString(formatLocale())}+` : n);
  const coverage = (tab: AlertTab) =>
    tab !== 'all'
      ? listed[tab]
      : Object.values(listed).reduce((sum, list) => ({ shown: sum.shown + list.shown, total: sum.total + Math.max(list.shown, list.total) }), { shown: 0, total: 0 });

  // Rows and counts of a list that is still on its way are unknown, not none.
  const securityPending = maySeeSecurity && securityQuery.isPending;
  const tabPending: Record<AlertTab, boolean> = {
    all: alertInstancesQuery.isPending || incidentsQuery.isPending || securityPending,
    rules: alertInstancesQuery.isPending,
    incidents: incidentsQuery.isPending,
    security: securityPending,
  };
  const statsPending = tabPending.all || alertRuleStatsQuery.isPending || correlationStatsQuery.isPending;
  const isRefreshing = alertInstancesQuery.isFetching || incidentsQuery.isFetching || securityQuery.isFetching;
  const hasQueryError = alertRuleStatsQuery.isError || alertInstancesQuery.isError || correlationStatsQuery.isError || incidentsQuery.isError || securityQuery.isError;

  // A count whose source failed is unknown, not zero.
  const unknown = (failed: boolean, n: number | string): number | string => (failed ? '-' : n);
  const anyListFailed = alertInstancesQuery.isError || incidentsQuery.isError || securityQuery.isError;
  const tabFailed: Record<AlertTab, boolean> = {
    all: anyListFailed,
    rules: alertInstancesQuery.isError,
    incidents: incidentsQuery.isError,
    security: securityQuery.isError,
  };
  const tabError: Record<AlertTab, unknown> = {
    all: alertInstancesQuery.error ?? incidentsQuery.error ?? securityQuery.error,
    rules: alertInstancesQuery.error,
    incidents: incidentsQuery.error,
    security: securityQuery.error,
  };

  const refetchAll = () => {
    alertRuleStatsQuery.refetch();
    alertInstancesQuery.refetch();
    correlationStatsQuery.refetch();
    incidentsQuery.refetch();
    if (maySeeSecurity) securityQuery.refetch();
  };

  // ── Column definition ──

  const unifiedColumns: DataTableColumn<UnifiedAlert>[] = [
    {
      id: 'severity',
      phoneLead: true,
      header: t('AlertsPage.columns.severity'),
      accessorFn: (row) => severityRank(row.severity),
      sortable: true,
      cell: (row) => (
        <StatusBadge variant={SEVERITY_VARIANT[row.severity] || 'info'} hideIcon size="sm">
          {t(`AlertsPage.severity.${row.severity}`, { defaultValue: humanizeEventType(row.severity) })}
        </StatusBadge>
      ),
    },
    {
      id: 'source',
      header: t('AlertsPage.columns.source'),
      accessorKey: 'source',
      sortable: true,
      cell: (row) => {
        const s = SOURCE_LABELS[row.source];
        return <StatusBadge variant={s.variant} hideIcon size="sm">{t(`AlertsPage.${s.labelKey}`)}</StatusBadge>;
      },
    },
    {
      id: 'title',
      phoneLead: true,
      header: t('AlertsPage.columns.title'),
      accessorKey: 'title',
      cell: (row) => (
        <div className="max-w-md">
          <span className="font-medium">{row.title}</span>
          <p title={row.description} className="text-xs text-muted-foreground truncate mt-0.5">{row.description}</p>
        </div>
      ),
    },
    {
      id: 'status',
      header: t('AlertsPage.columns.status'),
      accessorKey: 'status',
      sortable: true,
      cell: (row) => (
        <StatusBadge variant={STATUS_VARIANT[row.status] || 'neutral'} size="sm">
          {statusLabel(t, row.status)}
        </StatusBadge>
      ),
    },
    {
      id: 'time',
      header: t('AlertsPage.columns.time'),
      accessorKey: 'timestamp',
      sortable: true,
      cell: (row) => (
        <span title={formatDateTime(new Date(row.timestamp))} className="text-sm text-muted-foreground whitespace-nowrap">
          {row.timestamp && isValid(new Date(row.timestamp))
            ? relativeTime(new Date(row.timestamp), { style: 'long' })
            : '-'}
        </span>
      ),
    },
    {
      id: 'actions',
      header: '',
      cell: (row) => (
        <Button aria-label={t('common:viewNamed', { name: row.title })} variant="ghost" size="sm" onClick={() => setSelectedUnified(row)}>
          <Eye className="h-4 w-4" />
        </Button>
      ),
    },
  ];

  // ── Bulk Actions ──

  type Change = (alert: UnifiedAlert) => (() => Promise<unknown>) | undefined;

  /** One change for every chosen row that can take it: alerts and incidents can be chosen together. */
  function runOnSelected(change: Change) {
    const jobs = selectedAlerts.flatMap((alert) => {
      const run = change(alert);
      return run ? [{ title: alert.title, run }] : [];
    });
    const total = selectedAlerts.length;
    void bulkRun(jobs, (job) => job.title, (job) => job.run(), () => {
      forgetAlertLists(queryClient);
      forgetIncidentLists(queryClient);
    }, {
      title: t('AlertsPage.bulk.done', { done: jobs.length, total }),
      description: jobs.length < total ? t('AlertsPage.bulk.leftOut') : undefined,
    });
    // The table keeps its own ticks: they stayed on the rows after the bar was gone.
    selectionInfo?.clearSelection();
    setSelectedAlerts([]);
  }

  /** An action that no chosen row can take did nothing, without a word. */
  const noneTakes = (change: Change) => !selectedAlerts.some((alert) => change(alert));

  // Security events are skipped: there is no review endpoint yet.
  const bulkAcknowledge: Change = ({ source, raw }) => {
    const { id, status } = raw as AlertInstance | Incident;
    if (source === 'rule' && status === 'firing') return () => alertRulesApi.acknowledgeAlert(id);
    if (source === 'incident' && status === 'open') return () => correlationApi.updateIncident(id, { status: 'investigating' });
    return undefined;
  };

  const bulkResolve: Change = ({ source, raw }) => {
    const { id, status } = raw as AlertInstance | Incident;
    if (source === 'rule' && canResolveAlert(raw as AlertInstance)) return () => alertRulesApi.resolveAlert(id);
    if (source === 'incident' && ['open', 'investigating', 'mitigating'].includes(status)) return () => correlationApi.updateIncident(id, { status: 'resolved' });
    return undefined;
  };

  const bulkSuppress: Change = ({ source, raw }) =>
    (source === 'rule' && !(raw as AlertInstance).suppressed
      ? () => alertRulesApi.suppressAlert(raw.id, { suppress_minutes: 60 })
      : undefined);

  // ── Single Actions ──

  function handleAcknowledge(alert: UnifiedAlert) {
    // Security-source events are intentionally not acknowledgeable from the UI
    // (no backend review endpoint yet), so canAcknowledge never fires for them
    // and this handler only handles rule/incident sources.
    if (alert.source === 'rule') {
      acknowledgeAlertMutation.mutate((alert.raw as AlertInstance).id);
    } else if (alert.source === 'incident') {
      updateIncidentMutation.mutate({
        id: (alert.raw as Incident).id,
        data: { status: 'investigating' },
      });
    }
    setSelectedUnified(null);
  }

  function handleResolve(alert: UnifiedAlert) {
    if (alert.source === 'rule') {
      resolveAlertMutation.mutate((alert.raw as AlertInstance).id);
    } else if (alert.source === 'incident') {
      updateIncidentMutation.mutate({
        id: (alert.raw as Incident).id,
        data: { status: 'resolved' },
      });
    }
    setSelectedUnified(null);
  }

  // ═══════════════════════════════════════════════════════════════════════
  //  Render
  // ═══════════════════════════════════════════════════════════════════════

  return (
    <div className="space-y-6">
      {/* Header */}
      <motion.div initial={{ opacity: 0, y: -20 }} animate={{ opacity: 1, y: 0 }}>
        <PageHeader
          title={t('AlertsPage.header.title')}
          description={t('AlertsPage.header.description')}
          icon={Bell}
          onRefresh={refetchAll}
          refreshing={isRefreshing}
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => markAllReadMutation.mutate()}
                disabled={markAllReadMutation.isPending || totalActive === 0}
              >
                <CheckSquare className="h-4 w-4 mr-2" />
                {t('AlertsPage.actions.markAllRead')}
              </Button>
              <DisabledReason reason={mayChangeAlerts ? undefined : t('AlertsPage.viewOnly')}>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => evaluateMutation.mutate()}
                  disabled={!mayChangeAlerts || evaluateMutation.isPending}
                >
                  <Play className="h-4 w-4 mr-2" />
                  {t('AlertsPage.actions.evaluateRules')}
                </Button>
              </DisabledReason>
              <DisabledReason reason={mayChangeIncidents && !siteLimited ? undefined : t('AlertsPage.correlateNeeds')}>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => triggerCorrelationMutation.mutate()}
                  disabled={!mayChangeIncidents || siteLimited || triggerCorrelationMutation.isPending}
                >
                  <Zap className="h-4 w-4 mr-2" />
                  {t('AlertsPage.actions.correlate')}
                </Button>
              </DisabledReason>
              <Button asChild size="sm"><Link to="/alert-rules">
                <Settings className="h-4 w-4 mr-2" />
                {t('AlertsPage.actions.manageRules')}
              </Link></Button>
            </div>
          }
        />
      </motion.div>

      {!mayChangeAlerts && !mayChangeIncidents && (
        <p className="text-sm text-muted-foreground">{t('AlertsPage.viewOnly')}</p>
      )}

      {hasQueryError && (
        <InlineErrorBanner onRetry={refetchAll}>{t('AlertsPage.errors.partialLoad')}</InlineErrorBanner>
      )}

      {/* Stats Row */}
      <StatsGrid
        columns={maySeeSecurity ? 5 : 4}
        isLoading={statsPending}
        stats={[
          { title: t('AlertsPage.stats.activeAlerts'), value: unknown(anyListFailed, atLeast(moreActive, totalActive)), icon: Siren, variant: 'destructive' },
          { title: t('AlertsPage.stats.critical'), value: unknown(anyListFailed, atLeast(moreActive, totalCritical)), icon: AlertCircle, variant: 'destructive' },
          { title: t('AlertsPage.stats.firingAlerts'), value: unknown(alertRuleStatsQuery.isError, firingRuleAlerts), icon: ShieldAlert, variant: 'primary', linkTo: '/alert-rules' },
          { title: t('AlertsPage.stats.openIncidents'), value: unknown(correlationStatsQuery.isError, openIncidents), icon: Layers, variant: 'info', linkTo: '/alerts/incidents' },
          ...(maySeeSecurity
            ? [{ title: t('AlertsPage.stats.failedSecurity'), value: unknown(securityQuery.isError, atLeast(securityCut, failedSecurity)), icon: Shield, variant: 'destructive' as const, linkTo: '/alerts/security' }]
            : []),
        ]}
      />

      {/* Full-width search */}
      <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.08 }}>
        <div className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <Input aria-label={t('AlertsPage.search.placeholder')}
              placeholder={t('AlertsPage.search.placeholder')}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="pl-9"
            />
          </div>
          <div className="flex flex-wrap gap-3">
            <Select value={severityFilter} onValueChange={setSeverityFilter}>
              <SelectTrigger aria-label={t('common:filterLabels.severity')} className="w-full sm:w-auto sm:min-w-[200px] sm:max-w-[280px]"><SelectValue placeholder={t('AlertsPage.filters.severityPlaceholder')} /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('AlertsPage.filters.allSeverities')}</SelectItem>
                <SelectItem value="critical">{t('AlertsPage.filters.critical')}</SelectItem>
                <SelectItem value="high">{t('AlertsPage.filters.high')}</SelectItem>
                <SelectItem value="warning">{t('AlertsPage.filters.warningMedium')}</SelectItem>
                <SelectItem value="low">{t('AlertsPage.filters.low')}</SelectItem>
                <SelectItem value="info">{t('AlertsPage.filters.info')}</SelectItem>
              </SelectContent>
            </Select>
            <Select value={statusFilter} onValueChange={setStatusFilter}>
              <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-full sm:w-auto sm:min-w-[200px] sm:max-w-[280px]"><SelectValue placeholder={t('AlertsPage.filters.statusPlaceholder')} /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('AlertsPage.filters.allStatus')}</SelectItem>
                <SelectItem value="active">{t('AlertsPage.filters.active')}</SelectItem>
                <SelectItem value="acknowledged">{t('AlertsPage.filters.acknowledged')}</SelectItem>
                <SelectItem value="resolved">{t('AlertsPage.filters.resolved')}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>
      </motion.div>

      {/* Bulk Actions Bar */}
      <BulkActionsBar
        selectedCount={selectedAlerts.length}
        onClear={() => selectionInfo?.clearSelection()}
        itemName={t('AlertsPage.bulk.itemName')}
        totalCount={tabData[activeTab].length}
        isAllPageSelected={selectionInfo?.isAllPageSelected}
        onSelectAll={selectionInfo?.selectAll}
        actions={[
          {
            label: t('AlertsPage.bulk.acknowledge'),
            icon: Check,
            disabled: refusedSelection || noneTakes(bulkAcknowledge),
            onClick: () => runOnSelected(bulkAcknowledge),
          },
          {
            label: t('AlertsPage.bulk.resolve'),
            icon: CheckCircle,
            disabled: refusedSelection || noneTakes(bulkResolve),
            onClick: () => runOnSelected(bulkResolve),
          },
          {
            label: t('AlertsPage.bulk.suppress1h'),
            icon: BellOff,
            disabled: !mayChangeAlerts || selectedAlerts.some((a) => a.source === 'rule' && !mayChange(a)) || noneTakes(bulkSuppress),
            onClick: () => runOnSelected(bulkSuppress),
          },
        ]}
      >
        {refusedSelection ? (
          <span className="text-xs opacity-70">{t('AlertsPage.bulk.notAll')}</span>
        ) : [bulkAcknowledge, bulkResolve, bulkSuppress].some(noneTakes) && (
          <span className="text-xs opacity-70">{t('AlertsPage.bulk.noneTakes')}</span>
        )}
      </BulkActionsBar>

      {/* Tabbed Alert Table */}
      <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.1 }}>
        <Tabs value={activeTab} onValueChange={setActiveTab}>
          <TabsList>
            <TabsTrigger value="all">{t('AlertsPage.tabs.all')}{!tabPending.all && <TabCount>{unknown(tabFailed.all, tabData.all.length)}</TabCount>}</TabsTrigger>
            <TabsTrigger value="rules">{t('AlertsPage.tabs.rules')}{!tabPending.rules && <TabCount>{unknown(tabFailed.rules, tabData.rules.length)}</TabCount>}</TabsTrigger>
            <TabsTrigger value="incidents">{t('AlertsPage.tabs.incidents')}{!tabPending.incidents && <TabCount>{unknown(tabFailed.incidents, tabData.incidents.length)}</TabCount>}</TabsTrigger>
            {maySeeSecurity && (
              <TabsTrigger value="security">{t('AlertsPage.tabs.security')}{!tabPending.security && <TabCount>{unknown(tabFailed.security, tabData.security.length)}</TabCount>}</TabsTrigger>
            )}
          </TabsList>

          {tabs.map((tab) => (
            <TabsContent key={tab} value={tab} className="mt-4 space-y-3">
              <ListCapNote {...coverage(tab)} />
              <DataTable
                columns={unifiedColumns}
                data={tabData[tab]}
                searchable={false}
                selectable={tab === 'rules' ? mayChangeAlerts : tab === 'incidents' ? mayChangeIncidents : mayChangeAlerts || mayChangeIncidents}
                onSelectionChange={handleSelectionChange}
                paginated
                defaultPageSize={25}
                itemName={t('AlertsPage.dataTable.itemName')}
                getRowId={(row) => row.id}
                getRowLabel={(row) => row.title}
                isLoading={tabPending[tab] && tabData[tab].length === 0}
                emptyState={
                  tabFailed[tab] ? (
                    <ErrorState error={tabError[tab]} onRetry={refetchAll} />
                  ) : (
                  <EmptyState
                    icon={CheckCircle}
                    title={t('AlertsPage.empty.title')}
                    description={
                      search || severityFilter !== 'all' || statusFilter !== 'all'
                        ? t('AlertsPage.empty.filtered')
                        : t('AlertsPage.empty.none')
                    }
                  />
                  )
                }
              />
            </TabsContent>
          ))}
        </Tabs>
      </motion.div>

      {/* Quick link to Alert Rules */}
      <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 0.2 }}>
        <Card className={cn('border-dashed border-muted-foreground/30 hover:border-primary/50 transition-colors cursor-pointer', PRESSABLE_FOCUS)} {...opensPage('/alert-rules', navigate)}>
          <CardContent noOffset className="py-4">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <Settings className="h-5 w-5 shrink-0 text-muted-foreground" />
                <div>
                  <p className="font-medium text-sm">{t('AlertsPage.engineCard.title')}</p>
                  <p className="text-xs text-muted-foreground">
                    {t('AlertsPage.engineCard.description')}
                  </p>
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-3 text-muted-foreground">
                {ruleStats && <span className="text-sm">{t('AlertsPage.engineCard.activeRules', { count: ruleStats.active_rules || 0 })}</span>}
                <ArrowRight className="h-4 w-4" />
              </div>
            </div>
          </CardContent>
        </Card>
      </motion.div>

      {/* Detail Dialog */}
      <UnifiedAlertDetail
        // The suppress form belongs to the alert it was opened for.
        key={selectedUnified?.id ?? 'none'}
        alert={openUnified}
        mayChange={!!openUnified && mayChange(openUnified)}
        onClose={() => setSelectedUnified(null)}
        onAcknowledge={handleAcknowledge}
        onResolve={handleResolve}
        onSuppress={(alert, minutes, reason) => {
          // It closes with the answer: a refusal took the reason somebody typed along.
          if (alert.source === 'rule') {
            suppressAlertMutation.mutate({ id: (alert.raw as AlertInstance).id, minutes, reason }, { onSuccess: () => setSelectedUnified(null) });
          }
        }}
        suppressing={suppressAlertMutation.isPending}
        incidentEvents={incidentEventsQuery.data || []}
        incidentEventsLoading={incidentEventsQuery.isLoading}
        incidentEventsFailed={!incidentEventsQuery.data && incidentEventsQuery.error}
        onRetryIncidentEvents={() => void incidentEventsQuery.refetch()}
      />
    </div>
  );
}

// ═════════════════════════════════════════════════════════════════════════
//  Unified Alert Detail Dialog
// ═════════════════════════════════════════════════════════════════════════

function UnifiedAlertDetail({
  alert, mayChange, onClose, onAcknowledge, onResolve, onSuppress, suppressing, incidentEvents, incidentEventsLoading, incidentEventsFailed, onRetryIncidentEvents,
}: {
  alert: UnifiedAlert | null;
  mayChange: boolean;
  onClose: () => void;
  onAcknowledge: (a: UnifiedAlert) => void;
  onResolve: (a: UnifiedAlert) => void;
  onSuppress: (a: UnifiedAlert, minutes: number, reason?: string) => void;
  suppressing: boolean;
  incidentEvents: IncidentEvent[];
  incidentEventsLoading: boolean;
  incidentEventsFailed: unknown;
  onRetryIncidentEvents: () => void;
}) {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('alerts');
  const [suppressMinutes, setSuppressMinutes] = useState(60);
  const [suppressReason, setSuppressReason] = useState('');
  const [showSuppress, setShowSuppress] = useState(false);

  if (!alert) return null;

  const raw = alert.raw;
  const sourceInfo = SOURCE_LABELS[alert.source];

  // Security-source events have NO backend review/acknowledge endpoint yet, so we
  // do NOT surface an Acknowledge affordance for them (firing one would be a no-op).
  // TODO(post-launch): re-enable once PATCH /audit/security/{id}/review ships.
  const canAcknowledge =
    (alert.source === 'rule' && (raw as AlertInstance).status === 'firing') ||
    (alert.source === 'incident' && (raw as Incident).status === 'open');

  const canResolve =
    (alert.source === 'rule' && canResolveAlert(raw as AlertInstance)) ||
    (alert.source === 'incident' && ['open', 'investigating', 'mitigating'].includes((raw as Incident).status));

  const canSuppress = alert.source === 'rule' && !(raw as AlertInstance).suppressed;

  return (
    <Dialog open={!!alert} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 flex-wrap">
            <StatusBadge variant={SEVERITY_VARIANT[alert.severity] || 'info'} hideIcon size="sm">
              {t(`AlertsPage.severity.${alert.severity}`, { defaultValue: humanizeEventType(alert.severity) })}
            </StatusBadge>
            <StatusBadge variant={sourceInfo.variant} hideIcon size="sm">{t(`AlertsPage.${sourceInfo.labelKey}`)}</StatusBadge>
            <span className="text-lg">{alert.title}</span>
          </DialogTitle>
          <DialogDescription>
            {alert.timestamp && isValid(new Date(alert.timestamp))
              ? `${formatDateTime(new Date(alert.timestamp), 'dateTime')} · ${relativeTime(new Date(alert.timestamp), { style: 'long' })}`
              : '-'}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-4 text-sm">
            <div>
              <Label className="text-muted-foreground">{t('AlertsPage.detail.status')}</Label>
              <div className="mt-1">
                <StatusBadge variant={STATUS_VARIANT[alert.status] || 'neutral'} size="sm">
                  {statusLabel(t, alert.status)}
                </StatusBadge>
              </div>
            </div>
            <div>
              <Label className="text-muted-foreground">{t('AlertsPage.detail.source')}</Label>
              <div className="mt-1">
                <StatusBadge variant={sourceInfo.variant} hideIcon size="sm">{t(`AlertsPage.${sourceInfo.labelKey}`)}</StatusBadge>
              </div>
            </div>
          </div>

          {alert.description && (
            <div>
              <Label className="text-muted-foreground">{t('AlertsPage.detail.description')}</Label>
              <p className="mt-1 text-sm">{alert.description}</p>
            </div>
          )}

          {alert.source === 'rule' && <StillToSettleNote alert={raw as AlertInstance} />}
          {alert.source === 'rule' && <AlertRuleDetail instance={raw as AlertInstance} />}
          {alert.source === 'incident' && (
            <IncidentDetail
              incident={raw as Incident}
              events={incidentEvents}
              eventsLoading={incidentEventsLoading}
              eventsFailed={incidentEventsFailed}
              onRetryEvents={onRetryIncidentEvents}
            />
          )}
          {alert.source === 'security' && <SecurityDetail event={raw as SecurityEvent} />}

          {canSuppress && showSuppress && (
            <div className="p-3 border rounded-lg space-y-3">
              <h3 className="text-sm font-medium">{t('AlertsPage.suppress.title')}</h3>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <Label>{t('AlertsPage.suppress.durationLabel')}</Label>
                  <IntegerInput aria-label={t('AlertsPage.suppress.durationLabel')} value={suppressMinutes} onValueChange={(n) => setSuppressMinutes(n)} min={5} max={43200} />
                </div>
                <div>
                  <Label>{t('AlertsPage.suppress.reasonLabel')}</Label>
                  <Input aria-label={t('AlertsPage.suppress.reasonLabel')} value={suppressReason} onChange={(e) => setSuppressReason(e.target.value)} placeholder={t('AlertsPage.suppress.reasonPlaceholder')} />
                </div>
              </div>
              <div className="flex gap-2">
                <Button size="sm" variant="outline" onClick={() => setShowSuppress(false)}>{t('AlertsPage.suppress.cancel')}</Button>
                <Button size="sm" disabled={suppressing} onClick={() => onSuppress(alert, Math.min(43200, Math.max(5, Math.round(suppressMinutes) || 5)), suppressReason || undefined)}>
                  {t('AlertsPage.suppress.confirm')}
                </Button>
              </div>
            </div>
          )}

          {!mayChange && (canSuppress || canAcknowledge || canResolve) && (
            <p className="text-sm text-muted-foreground">{t('AlertsPage.detail.noAccess')}</p>
          )}
        </div>

        <DialogFooter className="flex-wrap gap-2">
          {canSuppress && !showSuppress && (
            <Button variant="outline" size="sm" disabled={!mayChange} onClick={() => setShowSuppress(true)}>
              <BellOff className="h-4 w-4 mr-2" />{t('AlertsPage.detail.suppress')}
            </Button>
          )}
          {canAcknowledge && (
            <Button variant="outline" size="sm" disabled={!mayChange} onClick={() => onAcknowledge(alert)}>
              <Check className="h-4 w-4 mr-2" />{alert.source === 'incident' ? t('AlertsPage.detail.investigate') : t('AlertsPage.detail.acknowledge')}
            </Button>
          )}
          {canResolve && (
            <Button size="sm" disabled={!mayChange} onClick={() => onResolve(alert)}>
              <CheckCircle className="h-4 w-4 mr-2" />{t('AlertsPage.detail.resolve')}
            </Button>
          )}
          <Button variant="ghost" size="sm" onClick={onClose}>{t('AlertsPage.detail.close')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ─── Source-specific detail sub-components ───────────────────────────────

function AlertRuleDetail({ instance }: { instance: AlertInstance }) {
  const { t } = useTranslation('alerts');
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 gap-3 text-sm">
        <AlertSubject alert={instance} />
        <div>
          <Label className="text-muted-foreground">{t('AlertsPage.ruleDetail.occurrences')}</Label>
          <p className="mt-1 font-mono">{instance.occurrence_count}</p>
        </div>
        <div>
          <Label className="text-muted-foreground">{t('AlertsPage.ruleDetail.notificationsSent')}</Label>
          <p className="mt-1 font-mono">{instance.notifications_sent}</p>
        </div>
        {instance.acknowledged_at && isValid(new Date(instance.acknowledged_at)) && (
          <div>
            <Label className="text-muted-foreground">{t('AlertsPage.ruleDetail.acknowledged')}</Label>
            <p className="mt-1">{formatDateTime(new Date(instance.acknowledged_at), 'dateTime')}</p>
          </div>
        )}
        {instance.resolved_at && isValid(new Date(instance.resolved_at)) && (
          <div>
            <Label className="text-muted-foreground">{t('AlertsPage.ruleDetail.resolved')}</Label>
            <p className="mt-1">{formatDateTime(new Date(instance.resolved_at), 'dateTime')}</p>
          </div>
        )}
        {instance.suppressed && instance.suppressed_until && isValid(new Date(instance.suppressed_until)) && (
          <div>
            <Label className="text-muted-foreground">{t('AlertsPage.ruleDetail.suppressedUntil')}</Label>
            <p className="mt-1">{formatDateTime(new Date(instance.suppressed_until), 'dateTime')}</p>
          </div>
        )}
        {instance.suppressed && instance.suppression_reason && (
          <div>
            <Label className="text-muted-foreground">{t('AlertsPage.ruleDetail.suppressionReason')}</Label>
            <p className="mt-1 break-words">{instance.suppression_reason}</p>
          </div>
        )}
      </div>
      {instance.tags && instance.tags.length > 0 && (
        <div>
          <Label className="text-muted-foreground">{t('AlertsPage.ruleDetail.tags')}</Label>
          <div className="flex flex-wrap gap-1 mt-1">
            {instance.tags.map((tag) => <Badge key={tag} variant="outline">{tag}</Badge>)}
          </div>
        </div>
      )}
      {Object.keys(instance.details || {}).length > 0 && (
        <div>
          <Label className="text-muted-foreground">{t('AlertsPage.ruleDetail.details')}</Label>
          <div className="mt-1"><ObjectView value={instance.details} /></div>
        </div>
      )}
    </div>
  );
}

function IncidentDetail({ incident, events, eventsLoading, eventsFailed, onRetryEvents }: {
  incident: Incident;
  events: IncidentEvent[];
  eventsLoading: boolean;
  eventsFailed: unknown;
  onRetryEvents: () => void;
}) {
  const { t } = useTranslation('alerts');
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 gap-3 text-sm">
        <div>
          <Label className="text-muted-foreground">{t('AlertsPage.incidentDetail.eventCount')}</Label>
          <p className="mt-1 font-mono">{incident.event_count}</p>
        </div>
        <div>
          <Label className="text-muted-foreground">{t('AlertsPage.incidentDetail.affectedDevices')}</Label>
          <p className="mt-1">{incident.affected_devices?.length || 0}</p>
        </div>
        {incident.assigned_to && (
          <div>
            <Label className="text-muted-foreground">{t('AlertsPage.incidentDetail.assignedTo')}</Label>
            <div className="mt-1"><AssigneeName userId={incident.assigned_to} /></div>
          </div>
        )}
        {incident.resolved_at && isValid(new Date(incident.resolved_at)) && (
          <div>
            <Label className="text-muted-foreground">{t('AlertsPage.incidentDetail.resolved')}</Label>
            <p className="mt-1">{formatDateTime(new Date(incident.resolved_at), 'dateTime')}</p>
          </div>
        )}
      </div>
      {incident.root_cause && (
        <div>
          <Label className="text-muted-foreground">{t('AlertsPage.incidentDetail.rootCause')}</Label>
          <p className="mt-1 text-sm">{incident.root_cause}</p>
        </div>
      )}
      {incident.resolution_notes && (
        <div>
          <Label className="text-muted-foreground">{t('AlertsPage.incidentDetail.resolutionNotes')}</Label>
          <p className="mt-1 text-sm">{incident.resolution_notes}</p>
        </div>
      )}
      {incident.tags && incident.tags.length > 0 && (
        <div>
          <Label className="text-muted-foreground">{t('AlertsPage.incidentDetail.tags')}</Label>
          <div className="flex flex-wrap gap-1 mt-1">
            {incident.tags.map((tag) => <Badge key={tag} variant="outline">{tag}</Badge>)}
          </div>
        </div>
      )}
      <div>
        <Label className="text-muted-foreground mb-2 block">{t('AlertsPage.incidentDetail.linkedEvents')}</Label>
        {eventsLoading ? (
          <Skeleton className="h-20" />
        ) : eventsFailed ? (
          <ErrorState variant="compact" error={eventsFailed} message={t('AlertsPage.incidentDetail.linkedEventsFailed')} onRetry={onRetryEvents} />
        ) : events.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t('AlertsPage.incidentDetail.noLinkedEvents')}</p>
        ) : (
          <div className="space-y-2 max-h-48 overflow-y-auto">
            {events.map((ev) => (
              <div key={ev.id} className="flex flex-wrap items-center gap-2 text-sm border rounded p-2">
                <Badge variant="outline">{ev.event_type || t('AlertsPage.incidentDetail.unknownEventType')}</Badge>
                <span className="text-muted-foreground">{ev.event_timestamp && isValid(new Date(ev.event_timestamp)) ? formatDateTime(new Date(ev.event_timestamp), 'dateTime') : ''}</span>
                {ev.matched_pattern && <span className="text-xs text-muted-foreground sm:ml-auto">{t('AlertsPage.incidentDetail.pattern', { pattern: ev.matched_pattern })}</span>}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function SecurityDetail({ event }: { event: SecurityEvent }) {
  const { t } = useTranslation('alerts');
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 gap-3 text-sm">
        <div>
          <Label className="text-muted-foreground">{t('AlertsPage.securityDetail.eventType')}</Label>
          <p className="mt-1 font-mono">{event.event_type}</p>
        </div>
        <div>
          <Label className="text-muted-foreground">{t('AlertsPage.securityDetail.status')}</Label>
          <div className="mt-1">
            <StatusBadge variant={event.success ? 'success' : 'error'} hideIcon size="sm">
              {event.success ? t('AlertsPage.securityDetail.success') : t('AlertsPage.securityDetail.failed')}
            </StatusBadge>
          </div>
        </div>
        {event.user_email && (
          <div>
            <Label className="text-muted-foreground">{t('AlertsPage.securityDetail.userEmail')}</Label>
            <p className="mt-1">{event.user_email}</p>
          </div>
        )}
        {event.ip_address && (
          <div>
            <Label className="text-muted-foreground">{t('AlertsPage.securityDetail.ipAddress')}</Label>
            <p className="mt-1 font-mono">{event.ip_address}</p>
          </div>
        )}
        {event.user_id && (
          <div>
            <Label className="text-muted-foreground">{t('AlertsPage.securityDetail.userId')}</Label>
            <p className="mt-1 font-mono text-xs">{event.user_id}</p>
          </div>
        )}
        <div>
          <Label className="text-muted-foreground">{t('AlertsPage.securityDetail.timestamp')}</Label>
          <p className="mt-1">{event.timestamp && isValid(new Date(event.timestamp)) ? formatDateTime(new Date(event.timestamp), 'dateTime') : '-'}</p>
        </div>
      </div>
      {event.risk_score !== undefined && event.risk_score !== null && (
        <div>
          <Label className="text-muted-foreground">{t('AlertsPage.securityDetail.riskScore')}</Label>
          <div className="flex items-center gap-2 mt-1">
            <div className="flex-1 bg-secondary rounded-full h-2">
              <div
                className={`h-2 rounded-full ${event.risk_score >= 80 ? 'bg-destructive' : event.risk_score >= 50 ? 'bg-degraded' : 'bg-warning'}`}
                style={{ width: `${event.risk_score}%` }}
              />
            </div>
            <span className="font-bold text-sm">{event.risk_score}/100</span>
          </div>
        </div>
      )}
      {Object.keys(event.details || {}).length > 0 && (
        <div>
          <Label className="text-muted-foreground">{t('AlertsPage.securityDetail.additionalDetails')}</Label>
          <div className="mt-1"><ObjectView value={event.details} /></div>
        </div>
      )}
    </div>
  );
}
