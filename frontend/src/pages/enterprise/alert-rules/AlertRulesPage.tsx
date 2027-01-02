// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Enterprise Alert Rules Engine
 * =============================================
 *
 * Full-featured alert rule configuration page:
 *   - CRUD for alert rules with threshold / pattern / anomaly types
 *   - Notification channel configuration per rule (Email, Slack, SMS, Webhook, Teams)
 *   - Channel-specific settings (email recipients, Slack channel, phone numbers)
 *   - Overview of firing alerts from rules
 *   - Connected navigation to /alerts console
 *   - Provider management (configured notification providers)
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { useState, useMemo, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { humanizeValue, statusText } from '@/lib/statusText';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import { useBulkRun } from '@/hooks/useBulkRun';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { motion } from 'framer-motion';
import {
  alertRulesApi,
  notificationApi,
  type AlertRule,
  type AlertRuleCreate,
  type AlertRuleUpdate,
  type AlertInstance,
  type AlertRuleStats,
  type NotificationProvider,
  type ProviderType,
} from '@/lib/api';
import { changedDescription } from '@/lib/changedDescription';
import { pausedByItsConditions, pausedReasonText } from './pausedReason';
import { AlertSubject } from '@/components/alerts/AlertSubject';
import { StillToSettleNote } from '@/components/alerts/StillToSettleNote';
import { canResolveAlert, mayResolveAlert, shownAlertStatus } from '@/components/alerts/settling';
import { useMayWrite, useMayWriteAt, useSiteLimited, ViewOnlyNote } from '@/components/auth/writeAccess';
import { useAuthStore } from '@/stores/authStore';
import { PageHeader, PageToolbar } from '@/components/layout';
import { ProviderSendRole } from '@/components/notifications/ProviderSendRole';
import { bySendOrder, knowsSendOrder } from '@/components/notifications/sendOrder';
import { StatsGrid } from '@/components/ui/stats-grid';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { StatusBadge, type StatusVariant } from '@/components/ui/status-indicator';
import { TypeBadge, typeLabel } from '@/components/ui/type-badge';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { SearchBar } from '@/components/ui/search-bar';
import { Label } from '@/components/ui/label';
import { Tabs, TabsContent, TabsList, TabsTrigger, TabCount } from '@/components/ui/tabs';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { PageSkeleton } from '@/components/ui/page-skeleton';
import { Skeleton } from '@/components/ui/skeleton';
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
import { Textarea } from '@/components/ui/textarea';
import { Switch } from '@/components/ui/switch';
import { Separator } from '@/components/ui/separator';
import { EmptyState, ErrorState, SearchEmptyState } from '@/components/ui/empty-state';
import { ListCapNote } from '@/components/ui/list-cap-note';
import { isValid } from 'date-fns';
import {
  AlertTriangle,
  ArrowLeft,
  Bell,
  BellOff,
  Check,
  CheckCircle,
  Eye,
  Globe,
  Mail,
  MessageSquare,
  Phone,
  Play,
  Plus,
  Settings,
  Shield,
  ShieldAlert,
  Hash,
  Trash2,
  Webhook,
  X,
  Zap,
} from 'lucide-react';
import { forgetAlertLists } from '@/lib/api/alertLists';
import { getApiErrorMessage } from '@/lib/api/errors';
import { relativeTime } from '@/lib/relativeTime';
import { formatDateTime } from '@/lib/formatLocale';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { useRememberedState } from '@/hooks/useRememberedState';
import { ObjectView } from '@/components/object-view/ObjectView';
import { providerTypeLabel } from '../components/providerType';
import { severityRank } from '../components/severityRank';

/** The event types the server keeps, the only ones a pattern rule can count (alert_rules.py `recorded_event_types`). */
const COUNTABLE_EVENTS = [
  'device.status.changed',
  'camera.alert.face',
  'camera.alert.intrusion',
  'camera.alert.line_cross',
  'camera.alert.tamper',
];

// ─── Constants ──────────────────────────────────────────────────────────

const PAGE_TABS = ['rules', 'alerts', 'channels'] as const;
type PageTab = (typeof PAGE_TABS)[number];

const SEVERITY_VARIANT: Record<string, StatusVariant> = {
  critical: 'severity_critical',
  high: 'severity_high',
  warning: 'severity_medium',
  medium: 'severity_medium',
  low: 'severity_low',
  info: 'severity_info',
};

const ALERT_STATUS_VARIANT: Record<string, StatusVariant> = {
  firing: 'error',
  acknowledged: 'warning',
  resolved: 'success',
  suppressed: 'neutral',
};

const CHANNEL_ICONS: Record<string, React.ElementType> = {
  email: Mail,
  slack: Hash,
  sms: Phone,
  webhook: Webhook,
  teams: MessageSquare,
  in_app: Bell,
};

const ruleTypeLabel = (type: string, t: TFunction): string =>
  t(`AlertRulesPage.ruleTypes.${type}`, { defaultValue: typeLabel(type) });

// Channel keys that drive the channel-label/summary UI. Labels are
// translated at the render site via ``buildChannelLabels(t)`` because
// module-scope cannot call the i18n hook.
const CHANNEL_KEYS = ['email', 'slack', 'sms', 'webhook', 'teams', 'in_app'] as const;

const buildChannelLabels = (t: (key: string) => string): Record<string, string> => ({
  email: t('AlertRulesPage.channels.email'),
  slack: t('AlertRulesPage.channels.slack'),
  sms: t('AlertRulesPage.channels.sms'),
  webhook: t('AlertRulesPage.channels.webhook'),
  teams: t('AlertRulesPage.channels.teams'),
  in_app: t('AlertRulesPage.channels.inApp'),
});

// ═════════════════════════════════════════════════════════════════════════
//  AlertRulesPage
// ═════════════════════════════════════════════════════════════════════════

export default function AlertRulesPage() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation(['enterprise', 'alerts']);
  const channelLabels = useMemo(() => buildChannelLabels(t), [t]);
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const confirm = useConfirm();
  const navigate = useNavigate();
  const { tab: urlTab } = useParams<{ tab?: string }>();
  const isOrgAdmin = useAuthStore((s) => !!(s.user?.is_org_admin || s.user?.is_superuser));
  const mayOpen = PAGE_TABS.includes(urlTab as PageTab) && (urlTab !== 'channels' || isOrgAdmin);
  const tab: PageTab = mayOpen ? (urlTab as PageTab) : 'rules';
  const setTab = (v: string) =>
    navigate(v === 'rules' ? '/alert-rules' : `/alert-rules/${v}`, { replace: true });

  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const [showCreate, setShowCreate] = useState(false);
  const [editingRule, setEditingRule] = useState<AlertRule | null>(null);
  // Each opening of a rule form: a save closes the form only if it is still the one the
  // save was made from (a slow save of a rule closed it after it was opened again).
  const opening = useRef(0);
  const openCreate = () => {
    opening.current += 1;
    setShowCreate(true);
  };
  const openEdit = (rule: AlertRule) => {
    opening.current += 1;
    setEditingRule(rule);
  };
  const [selectedAlert, setSelectedAlert] = useState<AlertInstance | null>(null);
  const [selectedRules, setSelectedRules] = useState<AlertRule[]>([]);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useRememberedState<string>('statusFilter', 'all');

  // The server's own rules (alert_rules.py): one permission each to add, change and delete a rule. Changing covers
  // the alerts and an evaluation too.
  // A new rule is for the whole organization (the form offers nothing else), which the server refuses a limited account.
  const siteLimited = useSiteLimited();
  const mayAdd = useMayWrite('alert:create');
  const mayCreate = mayAdd && !siteLimited;
  const mayUpdate = useMayWrite('alert:update');
  const mayDelete = useMayWrite('alert:delete');
  // A rule for sites takes "write" at each of them, an alert at its own site.
  const mayWriteAt = useMayWriteAt();
  const mayChangeRule = (permission: string, rule: AlertRule) =>
    rule.scope === 'site' && rule.scope_ids?.length
      ? rule.scope_ids.every((site) => mayWriteAt(permission, site))
      : mayWriteAt(permission) && !(siteLimited && (rule.scope === 'organization' || !rule.scope_ids?.length));

  // ── Queries ──

  const siteFilter = selectedSiteId ? { site_id: selectedSiteId } : {};

  const statsQuery = useQuery({
    queryKey: ['alert-rules-stats', { siteId: selectedSiteId }],
    queryFn: async () => (await alertRulesApi.getStats(siteFilter)).data,
    staleTime: 30_000,
    refetchInterval: 60_000,
  });

  const rulesQuery = useQuery({
    queryKey: ['alert-rules', { siteId: selectedSiteId }],
    queryFn: async () => (await alertRulesApi.listRules(siteFilter)).data,
    staleTime: 30_000,
    refetchInterval: 60_000,
  });

  const alertsQuery = useQuery({
    queryKey: ['alert-instances', { siteId: selectedSiteId }],
    queryFn: async () => (await alertRulesApi.listAlerts({ limit: 200, ...siteFilter })).data,
    staleTime: 15_000,
    refetchInterval: 30_000,
  });

  // Notification providers + provider-types are org-scoped; including
  // ``siteId`` in the queryKey only fragmented the cache without
  // changing the response (the API call doesn't forward site_id).
  // Only an organization admin may read the providers: for anybody else the request failed, and with it a red
  // "could not load" over the whole page.
  const providersQuery = useQuery({
    enabled: isOrgAdmin,
    queryKey: ['notification-providers'],
    queryFn: async () => (await notificationApi.getProviders()).data,
  });

  const providerTypesQuery = useQuery({
    queryKey: ['notification-provider-types'],
    queryFn: async () => (await notificationApi.getProviderTypes()).data,
  });

  // ── Mutations ──

  const createRuleMutation = useMutation({
    mutationFn: ({ data }: { data: AlertRuleCreate; from: number }) => alertRulesApi.createRule(data),
    onSuccess: (_res, { from }) => {
      queryClient.invalidateQueries({ queryKey: ['alert-rules'] });
      queryClient.invalidateQueries({ queryKey: ['alert-rules-stats'] });
      if (from === opening.current) setShowCreate(false);
    },
    onError: (err: any) => { toast({ title: t('AlertRulesPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertRulesPage.toast.createFailed')), variant: "destructive" }); },
  });

  const updateRuleMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: AlertRuleUpdate; from: number }) =>
      alertRulesApi.updateRule(id, data),
    onSuccess: (_res, { from }) => {
      queryClient.invalidateQueries({ queryKey: ['alert-rules'] });
      queryClient.invalidateQueries({ queryKey: ['alert-rules-stats'] });
      // A save that finishes after its form was dismissed must not close the form open
      // now, whichever rule it holds (the same rule opened again included).
      if (from === opening.current) setEditingRule(null);
    },
    onError: (err: any) => { toast({ title: t('AlertRulesPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertRulesPage.toast.updateFailed')), variant: "destructive" }); },
  });

  const rulesChanged = () => {
    queryClient.invalidateQueries({ queryKey: ['alert-rules'] });
    queryClient.invalidateQueries({ queryKey: ['alert-rules-stats'] });
  };
  // The server resolves the open alerts of a rule it deletes, and tells nobody.
  const rulesDeleted = () => {
    queryClient.invalidateQueries({ queryKey: ['alert-rules'] });
    forgetAlertLists(queryClient);
  };
  const deleteRuleMutation = useMutation({
    mutationFn: (id: string) => alertRulesApi.deleteRule(id),
    onSuccess: () => rulesDeleted(),
    onError: (err: any) => { toast({ title: t('AlertRulesPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertRulesPage.toast.deleteFailed')), variant: "destructive" }); },
  });

  const bulkRun = useBulkRun();
  const toggleRuleMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      alertRulesApi.updateRule(id, { status }),
    onSuccess: () => rulesChanged(),
    onError: (err: any) => { toast({ title: t('AlertRulesPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertRulesPage.toast.toggleFailed')), variant: "destructive" }); },
  });

  const acknowledgeAlertMutation = useMutation({
    mutationFn: (id: string) => alertRulesApi.acknowledgeAlert(id),
    onSuccess: () => {
      forgetAlertLists(queryClient);
    },
    onError: (err: any) => { toast({ title: t('AlertRulesPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertRulesPage.toast.acknowledgeFailed')), variant: "destructive" }); },
  });

  const resolveAlertMutation = useMutation({
    mutationFn: (id: string) => alertRulesApi.resolveAlert(id),
    onSuccess: (res) => {
      forgetAlertLists(queryClient);
      if (res.data?.still_to_settle) toast({ title: t('alerts:AlertsPage.status.still_to_settle'), description: t('alerts:AlertsPage.detail.stillToSettle') });
    },
    onError: (err: any) => { toast({ title: t('AlertRulesPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertRulesPage.toast.resolveFailed')), variant: "destructive" }); },
  });

  const evaluateMutation = useMutation({
    mutationFn: () => alertRulesApi.triggerEvaluation(),
    onSuccess: (res) => {
      const done = (res.data ?? {}) as { rules_evaluated?: number; alerts_fired?: number };
      toast({
        title: t('AlertRulesPage.toast.evaluatedTitle'),
        description: [
          t('AlertRulesPage.toast.rulesChecked', { count: done.rules_evaluated ?? 0 }),
          t('AlertRulesPage.toast.alertsFired', { count: done.alerts_fired ?? 0 }),
        ].join(' · '),
      });
      forgetAlertLists(queryClient);
    },
    onError: (err: any) => { toast({ title: t('AlertRulesPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertRulesPage.toast.evaluationFailed')), variant: "destructive" }); },
  });

  // The Channels tab's row-level "Test" button is a connectivity check,
  // does the provider's credentials work, can we reach the upstream? It
  // does NOT send a real notification. The full "send a real message
  // to a given recipient" flow lives in NotificationProvidersPage's
  // testing tab. The previous version called ``testProvider(id)``
  // without a recipient and the backend 400-ed every click with
  // "test_email query param required", switching to ``verifyProvider``
  // matches what the button promises.
  const testProviderMutation = useMutation({
    mutationFn: (providerId: string) => notificationApi.verifyProvider(providerId),
    // A check that failed is answered with 200 and ``success: false``: it is a failure and says why.
    onSuccess: (res) => {
      if (res.data?.success) {
        toast({ title: t('AlertRulesPage.toast.providerVerifiedTitle'), description: t('AlertRulesPage.toast.providerVerifiedDesc') });
      } else {
        toast({ title: t('AlertRulesPage.toast.verificationFailed'), description: res.data?.message || undefined, variant: 'destructive' });
      }
    },
    onError: (err: any) => { toast({ title: t('AlertRulesPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AlertRulesPage.toast.verificationFailed')), variant: "destructive" }); },
  });

  // ── Data ──

  const stats: AlertRuleStats | null = statsQuery.data || null;
  const rules: AlertRule[] = useMemo(() => rulesQuery.data?.rules ?? [], [rulesQuery.data?.rules]);
  const alerts: AlertInstance[] = useMemo(() => alertsQuery.data?.alerts ?? [], [alertsQuery.data?.alerts]);
  // An alert ends by itself: the open details follow the list, not the row as it was when it was opened.
  const openAlert = selectedAlert && (alerts.find((a) => a.id === selectedAlert.id) ?? selectedAlert);
  const providers: NotificationProvider[] = useMemo(() => providersQuery.data ?? [], [providersQuery.data]);
  const providerTypes: ProviderType[] = useMemo(() => providerTypesQuery.data ?? [], [providerTypesQuery.data]);

  // ── Filtered data ──

  const filteredRules = useMemo(() => {
    let list = rules;
    if (statusFilter !== 'all') list = list.filter((r) => r.status === statusFilter);
    if (search) {
      const q = search.toLowerCase();
      list = list.filter(
        (r) =>
          r.name.toLowerCase().includes(q) ||
          r.rule_type.toLowerCase().includes(q) ||
          ruleTypeLabel(r.rule_type, t).toLowerCase().includes(q) ||
          r.severity.toLowerCase().includes(q) ||
          statusText(t, r.severity).toLowerCase().includes(q)
      );
    }
    return list;
  }, [rules, search, statusFilter, t]);

  const hasActiveFilters = search !== '' || statusFilter !== 'all';

  const filteredProviders = useMemo(() => {
    if (!search) return providers;
    const q = search.toLowerCase();
    return providers.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.provider_type.toLowerCase().includes(q) ||
        providerTypeLabel(p.provider_type, providerTypes, t).toLowerCase().includes(q) ||
        p.channel.toLowerCase().includes(q) ||
        (channelLabels[p.channel] ?? '').toLowerCase().includes(q)
    );
  }, [providers, providerTypes, channelLabels, search, t]);

  const filteredAlerts = useMemo(() => {
    if (!search) return alerts;
    const q = search.toLowerCase();
    return alerts.filter(
      (a) =>
        a.title.toLowerCase().includes(q) ||
        a.message.toLowerCase().includes(q) ||
        a.severity.toLowerCase().includes(q) ||
        statusText(t, a.severity).toLowerCase().includes(q)
    );
  }, [alerts, search, t]);

  // ── Rule columns ──

  const ruleColumns: DataTableColumn<AlertRule>[] = [
    {
      id: 'name',
      header: t('AlertRulesPage.ruleColumns.rule'),
      accessorKey: 'name',
      cell: (row) => (
        <div className="max-w-xs">
          <span className="font-medium">{row.name}</span>
          {row.description && (
            <p title={row.description} className="text-xs text-muted-foreground truncate">{row.description}</p>
          )}
        </div>
      ),
    },
    {
      id: 'type',
      header: t('AlertRulesPage.ruleColumns.type'),
      accessorKey: 'rule_type',
      sortable: true,
      cell: (row) => <TypeBadge type={row.rule_type} label={ruleTypeLabel(row.rule_type, t)} />,
    },
    {
      id: 'severity',
      header: t('AlertRulesPage.ruleColumns.severity'),
      accessorFn: (row) => severityRank(row.severity),
      sortable: true,
      cell: (row) => (
        <StatusBadge variant={SEVERITY_VARIANT[row.severity] || 'severity_info'}>{statusText(t, row.severity)}</StatusBadge>
      ),
    },
    {
      id: 'status',
      header: t('AlertRulesPage.ruleColumns.status'),
      accessorKey: 'status',
      sortable: true,
      cell: (row) => {
        // A paused rule is not evaluated whatever its status says, so the status gives way to why.
        const paused = pausedReasonText(t, row);
        if (paused) {
          return (
            <span title={paused}>
              <StatusBadge variant="warning">{t('AlertRulesPage.paused.badge')}</StatusBadge>
              <span className="sr-only">: {paused}</span>
            </span>
          );
        }
        return (
          <StatusBadge variant={row.status === 'active' ? 'success' : 'neutral'}>
            {statusText(t, row.status)}
          </StatusBadge>
        );
      },
    },
    {
      id: 'channels',
      header: t('AlertRulesPage.ruleColumns.channels'),
      cell: (row) => {
        // As the editor shows them: a stored channel is on unless it says it is off.
        const channels = Object.keys(row.notification_channels || {}).filter(
          (key) => row.notification_channels[key]?.enabled !== false
        );
        if (channels.length === 0) return <span className="text-muted-foreground text-xs">{t('AlertRulesPage.common.none')}</span>;
        return (
          <div className="flex gap-1">
            {channels.map((ch) => {
              const Icon = CHANNEL_ICONS[ch] || Bell;
              return (
                <span key={ch} title={channelLabels[ch] || ch} className="text-muted-foreground">
                  <Icon className="h-4 w-4" />
                </span>
              );
            })}
          </div>
        );
      },
    },
    {
      id: 'scope',
      header: t('AlertRulesPage.ruleColumns.scope'),
      accessorKey: 'scope',
      cell: (row) => (
        <span className="text-sm">
          {t(`AlertRulesPage.scopes.${row.scope.replace(/_(\w)/g, (_m: string, c: string) => c.toUpperCase())}`, {
            defaultValue: humanizeValue(row.scope),
          })}
        </span>
      ),
    },
    {
      id: 'fire_count',
      header: t('AlertRulesPage.ruleColumns.fired'),
      accessorKey: 'fire_count',
      sortable: true,
      cell: (row) => <span className="font-mono text-sm">{row.fire_count}</span>,
    },
    {
      id: 'last_evaluated',
      header: t('AlertRulesPage.ruleColumns.lastEvaluated'),
      accessorKey: 'last_evaluated_at',
      sortable: true,
      cell: (row) =>
        row.last_evaluated_at ? (
          <span title={formatDateTime(new Date(row.last_evaluated_at))} className="text-sm text-muted-foreground whitespace-nowrap">
            {relativeTime(new Date(row.last_evaluated_at), { style: 'long' })}
          </span>
        ) : (
          <span className="text-muted-foreground text-xs">{t('AlertRulesPage.common.never')}</span>
        ),
    },
    {
      id: 'actions',
      header: '',
      cell: (row) => (
        <div className="flex gap-1">
          <Button disabled={!mayChangeRule('alert:update', row)} variant="ghost" size="sm" onClick={() => openEdit(row)} aria-label={t('common:editNamed', { name: row.name })} title={t('AlertRulesPage.actions.editRule')}>
            <Settings className="h-4 w-4" />
          </Button>
          <Button disabled={!mayChangeRule('alert:update', row) || toggleRuleMutation.isPending} aria-label={row.status === 'active' ? t('common:disableNamed', { name: row.name }) : t('common:enableNamed', { name: row.name })}
            variant="ghost"
            size="sm"
            onClick={() =>
              toggleRuleMutation.mutate({
                id: row.id,
                status: row.status === 'active' ? 'disabled' : 'active',
              })
            }
          >
            {row.status === 'active' ? (
              <BellOff className="h-4 w-4" />
            ) : (
              <Bell className="h-4 w-4" />
            )}
          </Button>
          <Button disabled={!mayChangeRule('alert:delete', row)} aria-label={t('common:deleteNamed', { name: row.name })}
            variant="ghost"
            size="sm"
            onClick={async () => {
              const ok = await confirm({
                title: t('AlertRulesPage.confirm.deleteRule', { name: row.name }),
                description: t('AlertRulesPage.confirm.deleteRuleDescription'),
                items: [row.name],
                confirmLabel: t('AlertRulesPage.confirm.deleteRuleAction'),
                destructive: true,
              });
              if (ok) deleteRuleMutation.mutate(row.id);
            }}
            className="text-destructive hover:text-destructive"
          >
            <Trash2 className="h-4 w-4" />
          </Button>
        </div>
      ),
    },
  ];

  // ── Alert columns ──

  const alertColumns: DataTableColumn<AlertInstance>[] = [
    {
      id: 'severity',
      header: t('AlertRulesPage.alertColumns.severity'),
      accessorFn: (row) => severityRank(row.severity),
      sortable: true,
      cell: (row) => (
        <StatusBadge variant={SEVERITY_VARIANT[row.severity] || 'severity_info'}>{statusText(t, row.severity)}</StatusBadge>
      ),
    },
    {
      id: 'title',
      phoneLead: true,
      header: t('AlertRulesPage.alertColumns.title'),
      accessorKey: 'title',
      cell: (row) => (
        <div className="min-w-44 max-w-sm">
          <span className="font-medium">{row.title}</span>
          <p title={row.message} className="text-xs text-muted-foreground line-clamp-3 break-words">{row.message}</p>
        </div>
      ),
    },
    {
      id: 'status',
      header: t('AlertRulesPage.alertColumns.status'),
      accessorKey: 'status',
      sortable: true,
      cell: (row) => {
        if (row.still_to_settle) return <StatusBadge variant="warning">{t('alerts:AlertsPage.status.still_to_settle')}</StatusBadge>;
        const s = shownAlertStatus(row);
        return (
          <StatusBadge variant={ALERT_STATUS_VARIANT[s] || 'neutral'}>
            {statusText(t, s)}
          </StatusBadge>
        );
      },
    },
    {
      id: 'occurrences',
      header: t('AlertRulesPage.alertColumns.count'),
      accessorKey: 'occurrence_count',
      sortable: true,
      cell: (row) => <span className="font-mono text-sm">{row.occurrence_count}</span>,
    },
    {
      id: 'notified',
      header: t('AlertRulesPage.alertColumns.notified'),
      accessorKey: 'notifications_sent',
      cell: (row) => <span className="font-mono text-sm">{row.notifications_sent}</span>,
    },
    {
      id: 'fired_at',
      header: t('AlertRulesPage.alertColumns.fired'),
      accessorKey: 'fired_at',
      sortable: true,
      cell: (row) => (
        <span title={formatDateTime(new Date(row.fired_at))} className="text-sm text-muted-foreground whitespace-nowrap">
          {relativeTime(new Date(row.fired_at), { style: 'long' })}
        </span>
      ),
    },
    {
      id: 'actions',
      header: '',
      cell: (row) => (
        <div className="flex gap-1">
          <Button aria-label={t('common:viewNamed', { name: row.title })} variant="ghost" size="sm" onClick={() => setSelectedAlert(row)}>
            <Eye className="h-4 w-4" />
          </Button>
          {row.status === 'firing' && (
            <Button disabled={!mayWriteAt('alert:update', row.site_id) || acknowledgeAlertMutation.isPending} aria-label={t('AlertRulesPage.actions.acknowledgeNamed', { name: row.title })} variant="ghost" size="sm" onClick={() => acknowledgeAlertMutation.mutate(row.id)}>
              <Check className="h-4 w-4" />
            </Button>
          )}
          {canResolveAlert(row) && (
            <Button disabled={!mayResolveAlert(row, mayWriteAt) || resolveAlertMutation.isPending} aria-label={t('AlertRulesPage.actions.resolveNamed', { name: row.title })} variant="ghost" size="sm" onClick={() => resolveAlertMutation.mutate(row.id)}>
              <CheckCircle className="h-4 w-4" />
            </Button>
          )}
        </div>
      ),
    },
  ];

  // ── Loading ──

  // Not over an open form: when the header's site is removed the lists are read anew, and what was typed was lost.
  if (statsQuery.isLoading && !showCreate && !editingRule) {
    return <PageSkeleton variant="list" statsCount={4} />;
  }

  // ═══════════════════════════════════════════════════════════════════════
  //  Render
  // ═══════════════════════════════════════════════════════════════════════

  return (
    <div className="space-y-6">
      {/* Header */}
      <motion.div initial={{ opacity: 0, y: -20 }} animate={{ opacity: 1, y: 0 }}>
        <PageHeader
          icon={ShieldAlert}
          title={t('AlertRulesPage.header.title')}
          description={t('AlertRulesPage.header.description')}
          onRefresh={() => {
            statsQuery.refetch();
            rulesQuery.refetch();
            alertsQuery.refetch();
            if (isOrgAdmin) providersQuery.refetch();
          }}
          refreshing={statsQuery.isFetching || rulesQuery.isFetching}
          actions={
            <div className="flex gap-2">
              <Button variant="outline" size="sm" asChild>
                <Link to="/alerts">
                  <ArrowLeft className="h-4 w-4 mr-2" />
                  {t('AlertRulesPage.actions.alertsConsole')}
                </Link>
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => evaluateMutation.mutate()}
                disabled={!mayUpdate || evaluateMutation.isPending}
              >
                <Play className="h-4 w-4 mr-2" />
                {t('AlertRulesPage.actions.evaluateNow')}
              </Button>
              <Button size="sm" disabled={!mayCreate} onClick={openCreate}>
                <Plus className="h-4 w-4 mr-2" />
                {t('AlertRulesPage.actions.newRule')}
              </Button>
            </div>
          }
        />
      </motion.div>

      <ViewOnlyNote show={!mayCreate && !mayUpdate && !mayDelete} />
      {mayAdd && siteLimited && (mayUpdate || mayDelete) && (
        <p className="text-sm text-muted-foreground">{t('AlertRulesPage.limitedNote')}</p>
      )}

      {/* Query Error Banner, also surfaces notification-channel
          query failures (previously silent: the Channels tab just
          showed an empty list with no signal). */}
      {(statsQuery.isError || rulesQuery.isError || alertsQuery.isError
        || providersQuery.isError || providerTypesQuery.isError) && (
        <Card className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('AlertRulesPage.errorBanner.message')}</span>
          </CardContent>
        </Card>
      )}

      {/* Stats */}
      <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.05 }}>
        {stats && (
          <StatsGrid
            stats={[
              { title: t('AlertRulesPage.stats.activeRules'), value: stats.active_rules, icon: Shield },
              { title: t('AlertRulesPage.stats.firingAlerts'), value: stats.firing_alerts, icon: ShieldAlert },
              { title: t('AlertRulesPage.stats.alerts24h'), value: stats.alerts_last_24h, icon: Bell },
              { title: t('AlertRulesPage.stats.criticalFiring'), value: stats.critical_firing, icon: AlertTriangle },
            ]}
          />
        )}
      </motion.div>

      {/* Toolbar */}
      <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.08 }}>
        <PageToolbar>
          <SearchBar
            value={search}
            resultCount={tab === 'rules' ? filteredRules.length : tab === 'alerts' ? filteredAlerts.length : filteredProviders.length}
            onChange={setSearch}
            placeholder={t('AlertRulesPage.toolbar.searchPlaceholder')}
            className="w-full sm:w-auto"
          />
          {/* Active and disabled are states of a rule: the other tabs have no such filter. */}
          {tab === 'rules' && (
            <Select value={statusFilter} onValueChange={setStatusFilter}>
              <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-full sm:w-auto sm:min-w-[200px] sm:max-w-[280px]"><SelectValue placeholder={t('AlertRulesPage.toolbar.allStatuses')} /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('AlertRulesPage.toolbar.allStatuses')}</SelectItem>
                <SelectItem value="active">{t('AlertRulesPage.toolbar.active')}</SelectItem>
                <SelectItem value="disabled">{t('AlertRulesPage.toolbar.disabled')}</SelectItem>
              </SelectContent>
            </Select>
          )}
          {(tab === 'rules' ? hasActiveFilters : search !== '') && (
            <Button variant="ghost" size="sm" onClick={() => { setSearch(''); setStatusFilter('all'); }}>
              {t('AlertRulesPage.toolbar.clearFilters')}
            </Button>
          )}
        </PageToolbar>
      </motion.div>

      {/* Tabs */}
      <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.1 }}>
        <Tabs value={tab} onValueChange={setTab}>
          <TabsList>
            <TabsTrigger value="rules">{t('AlertRulesPage.tabs.rules')}{rulesQuery.data && <TabCount>{rules.length}</TabCount>}</TabsTrigger>
            <TabsTrigger value="alerts">{t('AlertRulesPage.tabs.alerts')}{alertsQuery.data && <TabCount>{alertsQuery.data.total ?? alerts.length}</TabCount>}</TabsTrigger>
            {isOrgAdmin && (
              <TabsTrigger value="channels">
                {t('AlertRulesPage.tabs.channels')}{providersQuery.data && <TabCount>{providers.length}</TabCount>}
              </TabsTrigger>
            )}
          </TabsList>

          {/* ── Rules Tab ── */}
          <TabsContent value="rules" className="mt-4 space-y-4">
            {siteLimited && <p className="text-sm text-muted-foreground">{t('AlertRulesPage.hiddenRules')}</p>}
            <DataTable
              columns={ruleColumns}
              data={filteredRules} searchQuery={search}
              selectable={mayUpdate || mayDelete}
              onSelectionChange={setSelectedRules}
              selectedRows={selectedRules}
              getRowLabel={(r) => r.name}
              searchable={false}
              paginated
              defaultPageSize={25}
              isLoading={rulesQuery.isPending}
              itemName={t('AlertRulesPage.itemNames.rules')}
              getRowId={(r) => r.id}
              emptyState={
                rulesQuery.isError ? (
                  <ErrorState error={rulesQuery.error} onRetry={() => void rulesQuery.refetch()} />
                ) : (
                <EmptyState
                  icon={Bell}
                  title={t('AlertRulesPage.emptyRules.title')}
                  description={hasActiveFilters ? t('AlertRulesPage.emptyRules.searchDescription') : t('AlertRulesPage.emptyRules.description')}
                  action={!hasActiveFilters && mayCreate ? { label: t('AlertRulesPage.actions.newRule'), onClick: openCreate, icon: Plus } : undefined}
                />
                )
              }
            />
            <BulkActionsBar
              selectedCount={selectedRules.length}
              itemName={t('AlertRulesPage.itemNames.rule')}
              onClear={() => setSelectedRules([])}
              actions={[
                {
                  label: t('AlertRulesPage.bulkActions.enable'),
                  icon: Bell,
                  disabled: !selectedRules.every((rule) => mayChangeRule('alert:update', rule)),
                  onClick: () => {
                    void bulkRun(selectedRules, (r) => r.name, (r) => alertRulesApi.updateRule(r.id, { status: 'active' }), rulesChanged);
                    setSelectedRules([]);
                  },
                },
                {
                  label: t('AlertRulesPage.bulkActions.disable'),
                  icon: BellOff,
                  disabled: !selectedRules.every((rule) => mayChangeRule('alert:update', rule)),
                  onClick: () => {
                    void bulkRun(selectedRules, (r) => r.name, (r) => alertRulesApi.updateRule(r.id, { status: 'disabled' }), rulesChanged);
                    setSelectedRules([]);
                  },
                },
                {
                  label: t('AlertRulesPage.bulkActions.delete'),
                  icon: Trash2,
                  variant: 'destructive',
                  disabled: !selectedRules.every((rule) => mayChangeRule('alert:delete', rule)),
                  onClick: async () => {
                    const ok = await confirm({
                      title: t('AlertRulesPage.confirm.deleteRules', { count: selectedRules.length }),
                      description: t('AlertRulesPage.confirm.deleteRulesDescription'),
                      count: selectedRules.length,
                      items: selectedRules.map((r) => r.name),
                      confirmLabel: t('AlertRulesPage.confirm.deleteRulesAction'),
                      destructive: true,
                    });
                    if (ok) {
                      void bulkRun(selectedRules, (r) => r.name, (r) => alertRulesApi.deleteRule(r.id), rulesDeleted);
                      setSelectedRules([]);
                    }
                  },
                },
              ]}
            />
          </TabsContent>

          {/* ── Alerts Tab ── */}
          <TabsContent value="alerts" className="mt-4">
            {/* The newest alerts; the server sends at most 200 at once. */}
            <ListCapNote shown={alerts.length} total={alertsQuery.data?.total} className="mb-3" />
            <DataTable
              columns={alertColumns}
              data={filteredAlerts}
              searchQuery={search}
              searchable={false}
              paginated
              defaultPageSize={25}
              isLoading={alertsQuery.isPending}
              itemName={t('AlertRulesPage.itemNames.alerts')}
              emptyState={
                // "All clear" is a claim that nothing is firing: only an answer can make it.
                alertsQuery.isError ? (
                  <ErrorState error={alertsQuery.error} onRetry={() => void alertsQuery.refetch()} />
                ) : (
                <div className="text-center py-16">
                  <CheckCircle className="h-12 w-12 text-success mx-auto mb-4" />
                  <h2 className="text-lg font-medium">{t('AlertRulesPage.emptyAlerts.title')}</h2>
                  <p className="text-muted-foreground mt-1">{t('AlertRulesPage.emptyAlerts.description')}</p>
                </div>
                )
              }
            />
          </TabsContent>

          {/* ── Channels Tab ── */}
          <TabsContent value="channels" className="mt-4">
            {providersQuery.isError && !providersQuery.data ? (
              <ErrorState
                variant="card"
                error={providersQuery.error}
                message={t('AlertRulesPage.channelsTab.failed')}
                onRetry={() => void providersQuery.refetch()}
              />
            ) : !providersQuery.data ? (
              <Skeleton className="h-48 rounded-xl" />
            ) : (
              <ChannelsTab
                providers={providers}
                filtered={filteredProviders}
                providerTypes={providerTypes}
                search={search}
                onTest={(id) => testProviderMutation.mutate(id)}
                testPending={testProviderMutation.isPending}
              />
            )}
          </TabsContent>
        </Tabs>
      </motion.div>

      {/* Alert Detail Dialog */}
      <AlertDetailDialog
        alert={openAlert}
        mayUpdate={!!openAlert && mayResolveAlert(openAlert, mayWriteAt)}
        onClose={() => setSelectedAlert(null)}
        onAcknowledge={(id) => {
          acknowledgeAlertMutation.mutate(id);
          setSelectedAlert(null);
        }}
        onResolve={(id) => {
          resolveAlertMutation.mutate(id);
          setSelectedAlert(null);
        }}
      />

      {/* The rule forms are mounted only while open: the form's state is made from the
          rule it opens with and goes with it, so a closed or cancelled draft never reaches
          the next form (it was kept mounted, and a draft for one rule could be saved to
          another). The edit form is keyed by its rule. */}
      {showCreate && (
        <RuleFormDialog
          key="create"
          open
          onOpenChange={setShowCreate}
          onSubmit={(data) => createRuleMutation.mutate({ data, from: opening.current })}
          isPending={createRuleMutation.isPending}
          providers={providersQuery.data ?? null}
          title={t('AlertRulesPage.dialog.createTitle')}
        />
      )}
      {editingRule && (
        <RuleFormDialog
          key={editingRule.id}
          open
          onOpenChange={(open) => !open && setEditingRule(null)}
          onSubmit={(_data, changed) =>
            updateRuleMutation.mutate({
              id: editingRule.id,
              data: { ...changed, expected: openedValues(editingRule, changed) },
              from: opening.current,
            })
          }
          isPending={updateRuleMutation.isPending}
          providers={providersQuery.data ?? null}
          title={t('AlertRulesPage.dialog.editTitle')}
          initialData={editingRule}
        />
      )}
    </div>
  );
}

// ═════════════════════════════════════════════════════════════════════════
//  Notification Channels Tab
// ═════════════════════════════════════════════════════════════════════════

function ChannelsTab({
  providers,
  filtered,
  providerTypes,
  search,
  onTest,
  testPending,
}: {
  /** Every provider: the cards count these. */
  providers: NotificationProvider[];
  /** The ones the search leaves in the list. */
  filtered: NotificationProvider[];
  providerTypes: ProviderType[];
  search: string;
  onTest: (id: string) => void;
  testPending: boolean;
}) {
  const { t } = useTranslation('enterprise');
  const channelLabels = useMemo(() => buildChannelLabels(t), [t]);

  // Group by channel
  const channelGroups = useMemo(() => {
    const groups: Record<string, NotificationProvider[]> = {};
    for (const p of [...filtered].sort(bySendOrder)) {
      const ch = p.channel || 'other';
      if (!groups[ch]) groups[ch] = [];
      groups[ch].push(p);
    }
    return groups;
  }, [filtered]);

  const availableChannels = [...CHANNEL_KEYS];

  return (
    <div className="space-y-6">
      {/* Summary cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
        {availableChannels.map((ch) => {
          const Icon = CHANNEL_ICONS[ch] || Bell;
          const configured = providers.filter((p) => p.channel === ch);
          const count = configured.length;
          const enabled = configured.filter((p) => p.is_enabled).length;
          // The bell is a database row, not a delivery channel: it has no provider and works without one.
          const builtIn = ch === 'in_app';
          const ready = builtIn || count > 0;
          return (
            <Card key={ch} className={ready ? 'border-primary/30' : 'border-dashed'}>
              <CardContent noOffset className="pb-3 text-center">
                <Icon className={`h-6 w-6 mx-auto mb-2 ${ready ? 'text-primary' : 'text-muted-foreground'}`} />
                <p className="text-sm font-medium">{channelLabels[ch]}</p>
                <p className="text-xs text-muted-foreground">
                  {builtIn ? t('AlertRulesPage.channelsTab.builtIn') : count === 0 ? t('AlertRulesPage.channelsTab.notConfigured') : t('AlertRulesPage.channelsTab.activeCount', { enabled, count })}
                </p>
              </CardContent>
            </Card>
          );
        })}
      </div>

      {knowsSendOrder(providers) && (
        <p className="text-sm text-muted-foreground">
          {t('providerSendRole.rule')} {t('providerSendRole.sharedChannels')}
        </p>
      )}

      {/* Provider list */}
      {filtered.length === 0 && search.trim() ? (
        <SearchEmptyState query={search} variant="card" />
      ) : filtered.length === 0 ? (
        <Card>
          <CardContent noOffset className="py-12 text-center">
            <Bell className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
            <h2 className="text-lg font-medium">{t('AlertRulesPage.channelsTab.noProvidersTitle')}</h2>
            <p className="text-muted-foreground mt-1 mb-4 max-w-md mx-auto">
              {t('AlertRulesPage.channelsTab.noProvidersDescription')}
            </p>
            <Button variant="outline" asChild>
              <Link to="/settings/notifications">
                <Settings className="h-4 w-4 mr-2" />
                {t('AlertRulesPage.channelsTab.configureProviders')}
              </Link>
            </Button>
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-4">
          {Object.entries(channelGroups).map(([channel, channelProviders]) => (
            <Card key={channel}>
              <CardHeader className="pb-3">
                <CardTitle className="flex items-center gap-2 text-base">
                  {(() => {
                    const Icon = CHANNEL_ICONS[channel] || Bell;
                    return <Icon className="h-5 w-5" />;
                  })()}
                  {channelLabels[channel] || channel}
                  <Badge variant="secondary" className="ml-auto">
                    {t('AlertRulesPage.channelsTab.providerCount', { count: channelProviders.length })}
                  </Badge>
                </CardTitle>
              </CardHeader>
              <CardContent className="pt-0">
                <div className="space-y-3">
                  {channelProviders.map((provider) => (
                    <div
                      key={provider.id}
                      className="flex items-center justify-between p-3 border rounded-lg"
                    >
                      <div className="flex items-center gap-3">
                        <div
                          className={`h-2 w-2 shrink-0 rounded-full ${
                            provider.is_enabled ? 'bg-success' : 'bg-muted-foreground'
                          }`}
                          title={t(provider.is_enabled ? 'statusValues.enabled' : 'statusValues.disabled', { ns: 'common' })}
                        />
                        <span className="sr-only">
                          {t(provider.is_enabled ? 'statusValues.enabled' : 'statusValues.disabled', { ns: 'common' })}
                        </span>
                        <div>
                          <p className="font-medium text-sm">{provider.name}</p>
                          <p className="text-xs text-muted-foreground">{providerTypeLabel(provider.provider_type, providerTypes, t)}</p>
                          <ProviderSendRole
                            provider={provider}
                            channelProviders={providers.filter((p) => p.channel === provider.channel)}
                          />
                        </div>
                        {provider.is_default && (
                          <Badge variant="outline" className="text-xs">
                            {t('AlertRulesPage.channelsTab.default')}
                          </Badge>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => onTest(provider.id)}
                          disabled={testPending || !provider.is_enabled}
                        >
                          <Zap className="h-3 w-3 mr-1" />
                          {t('AlertRulesPage.channelsTab.test')}
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {/* Available provider types */}
      {providerTypes.length > 0 && (
        <Card className="border-dashed">
          <CardHeader className="pb-3">
            <CardTitle className="text-base text-muted-foreground">{t('AlertRulesPage.channelsTab.availableTypesTitle')}</CardTitle>
            <CardDescription>
              {t('AlertRulesPage.channelsTab.availableTypesDescription')}
            </CardDescription>
          </CardHeader>
          <CardContent className="pt-0">
            <div className="flex flex-wrap gap-2">
              {providerTypes.map((pt) => (
                <Badge key={pt.type} variant="outline" className="py-1.5 px-3">
                  {(() => {
                    const Icon = CHANNEL_ICONS[pt.channel] || Globe;
                    return <Icon className="h-3 w-3 mr-1.5" />;
                  })()}
                  {providerTypeLabel(pt.type, providerTypes, t)}
                </Badge>
              ))}
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

/** A whole number typed in a field, or ``fallback`` when there is none (0 stays 0). */
// The editor checks a number and saves it with the same reading: a whole number of seconds
// or counts is digits only ("1e2" or "90.5" is not one), a threshold or a deviation any
// finite number. NaN when it is not one.
/** ``value`` as text, its keys in one order at every level: two equal values read equal. */
function canonical(value: unknown): string {
  return JSON.stringify(value, (_key, v) =>
    v && typeof v === 'object' && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : v,
  );
}

/** The fields that say together what a check counts and how: the scope and its targets
 * say whose readings count (one operator widened a pattern to
 * the organization while another lowered its count for the site, and the rule fired on
 * single events from every site). */
const LINKED_FIELDS = [
  'rule_type',
  'conditions',
  'check_interval_seconds',
  'for_duration_seconds',
  'scope',
  'scope_ids',
  'device_types',
];

/** What ``rule`` stored for each field of ``changed``, as the form opened it: the API
 * applies the edit only while each still holds that, so a change another operator saved
 * while the form was open is never written over (it answers 409). */
function openedValues(rule: AlertRule, changed: Partial<AlertRuleCreate>): Record<string, unknown> {
  const stored = rule as unknown as Record<string, unknown>;
  const keys = Object.keys(changed);
  // The type, its conditions, the interval, the held duration and the scope read one
  // another: a type change clears the duration and is made over the conditions the form
  // opened (a threshold built from an anomaly's metric equals them and is left out); a
  // pattern or an anomaly without a window of its own counts over the interval; a held
  // duration reads recorded metrics only, never the event fallback a condition may need;
  // the scope says whose readings count. A change to any of them is made over all of
  // them (LINKED_FIELDS) as the form opened them, so another operator's
  // change to one answers 409 instead of combining with this edit unseen
  // (a type-only change took an interval saved
  // meanwhile for an anomaly's baseline, and a duration and a condition saved by two
  // operators made a rule that never fires).
  if (LINKED_FIELDS.some((key) => key in changed)) {
    for (const key of LINKED_FIELDS) if (!keys.includes(key)) keys.push(key);
  }
  return Object.fromEntries(keys.map((key) => [key, stored[key] ?? null]));
}

/** The fields of ``after`` that differ from ``before``. */
function changedFrom<T extends object>(before: T, after: T): Partial<T> {
  const changed: Partial<T> = {};
  for (const key of Object.keys(after) as (keyof T)[]) {
    if (canonical(after[key]) !== canonical(before[key])) changed[key] = after[key];
  }
  return changed;
}

/** The most events a pattern can be asked to count (the API's ceiling). */
const PATTERN_COUNT_LIMIT = 1_000_000;

/** The check interval as it is saved: the worker looks once a minute. */
function savedInterval(raw: string): number {
  return Math.max(60, Math.ceil(whole(raw) / 60) * 60);
}

function whole(raw: string): number {
  // A whole number JavaScript holds exactly: past 2^53 a count typed over a stored one
  // could read the same as the form opened it and be left out of the edit.
  const value = /^\s*-?\d+\s*$/.test(raw) ? parseInt(raw, 10) : NaN;
  return Number.isSafeInteger(value) ? value : NaN;
}

/** A decimal's sign, digits and exponent with no leading or trailing zeros ("0.10",
 * "1e-1" and "+.1" are one), or null for text that is no decimal. */
function decimalForm(text: string): string | null {
  const parts = /^([+-]?)(\d*)(?:\.(\d*))?(?:[eE]([+-]?\d+))?$/.exec(text.trim());
  if (!parts || (parts[2] === '' && (parts[3] ?? '') === '')) return null;
  const fraction = parts[3] ?? '';
  const digits = (parts[2] + fraction).replace(/^0+/, '');
  if (digits === '') return '0';
  const significant = digits.replace(/0+$/, '');
  const exponent = Number(parts[4] ?? 0) - fraction.length + (digits.length - significant.length);
  return `${parts[1] === '-' ? '-' : ''}${significant}e${exponent}`;
}

function decimal(raw: string): number {
  // Within what JavaScript holds exactly, and read as typed: past 2^53 a threshold typed
  // over a stored one could read the same as the form opened it and be left out of the
  // edit, or be sent as another number, and so could one with
  // more digits than a double keeps ("4503599627370496.5" read as 4503599627370496:
  //). A number reads as typed when its shortest form is the typed decimal.
  const value = raw.trim() === '' ? NaN : Number(raw);
  if (!(Math.abs(value) <= Number.MAX_SAFE_INTEGER)) return NaN;
  const typed = decimalForm(raw);
  return typed !== null && typed === decimalForm(String(value)) ? value : NaN;
}

/** Tags typed in the field for new ones: split at its commas and trimmed. A stored tag
 * is never read back from text: it is kept as a tag of its own (see ``tagList``). */
function typedTags(text: string): string[] {
  return text
    .split(',')
    .map((tag) => tag.trim())
    .filter(Boolean);
}

// ═════════════════════════════════════════════════════════════════════════
//  Create / Edit Rule Dialog
// ═════════════════════════════════════════════════════════════════════════

// A channel's setting as its field shows it: a list stored for a comma-separated field
// (recipients, phone numbers) shows as its entries joined by commas, as the input renders
// it (String); a setting the channel lacks shows as nothing.
function shownChannelSetting(value: unknown): string {
  return value ? String(value) : '';
}

/** The seconds the API takes for a rule's dedupe window. */
const DEDUPE_MIN = 60;
const DEDUPE_MAX = 604_800;

// The comparisons the alert worker makes (``alert_rules.py``); any other it refuses.
const RULE_OPERATORS: readonly unknown[] = ['>', '>=', '<', '<=', '==', '!='];

export function RuleFormDialog({
  open,
  onOpenChange,
  onSubmit,
  isPending,
  providers,
  title,
  initialData,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The whole rule as the form holds it, and what differs from the form as it opened
   * (an edit sends only that: a field the user did not touch keeps what is stored). */
  onSubmit: (data: AlertRuleCreate, changed: Partial<AlertRuleCreate>) => void;
  isPending: boolean;
  /** Null while nobody knows them: only an organization admin may read them, and the read can fail. */
  providers: NotificationProvider[] | null;
  title: string;
  initialData?: AlertRule;
}) {
  const { t } = useTranslation('enterprise');
  const pausedReason = initialData ? pausedReasonText(t, initialData) : null;
  const hasProvider = (channel: string) => !providers || providers.some((p) => p.channel === channel && p.is_enabled);
  const [name, setName] = useState(initialData?.name || '');
  const [description, setDescription] = useState(initialData?.description || '');
  const [ruleType, setRuleType] = useState(initialData?.rule_type || 'threshold');
  const [severity, setSeverity] = useState(initialData?.severity || 'warning');
  const [scope, setScope] = useState(initialData?.scope || 'organization');
  const [autoResolve, setAutoResolve] = useState(initialData?.auto_resolve ?? true);
  const [notifyOnResolve, setNotifyOnResolve] = useState(initialData?.notify_on_resolve ?? false);
  const [checkInterval, setCheckInterval] = useState(String(initialData?.check_interval_seconds || 180));
  const [forDuration, setForDuration] = useState(String(initialData?.for_duration_seconds || 0));
  // A stored 0 is a value (no cooldown), not a missing one.
  const [cooldown, setCooldown] = useState(String(initialData?.cooldown_seconds ?? 300));
  const [dedupeWindow, setDedupeWindow] = useState(String(initialData?.dedupe_window_seconds ?? 3600));
  // Tags one by one: a stored tag keeps its text exactly (a comma or a space in it
  // included) until it is removed, and typed ones are added beside it. Joined in one
  // text field, stored tags could not be told apart again: "London", "UK" and
  // "London, UK" were sent as two "London, UK", and ",edge" typed after "London, UK"
  // split it.
  const [tagList, setTagList] = useState<string[]>(() => [...(initialData?.tags ?? [])]);
  const [tagDraft, setTagDraft] = useState('');
  const addTypedTags = () => {
    const typed = typedTags(tagDraft);
    if (typed.length > 0) setTagList((list) => [...list, ...typed]);
    setTagDraft('');
  };

  // Conditions based on type
  const initConditions = initialData?.conditions || {};
  // The condition fields the user changed. A rule saved with its own type keeps every
  // other condition exactly as stored: a count stored as null stays null (the worker skips
  // the rule; it was saved as 1 and fired on one event), a window it never had stays
  // absent (it counts over the check interval).
  const [touchedConditions, setTouchedConditions] = useState<ReadonlySet<string>>(() => new Set());
  const touched = <T,>(key: string, set: (value: T) => void) => (value: T) => {
    setTouchedConditions((prev) => (prev.has(key) ? prev : new Set(prev).add(key)));
    set(value);
  };
  const [metric, setMetricValue] = useState(initConditions.metric || '');
  // A stored operator the worker does not take (null, "", "=": it refuses the rule; only an
  // absent one is read as ">") opens with none chosen, so choosing any one, ">" included,
  // is a change. Shown as ">", choosing ">" was no change in the select and the null
  // stayed (G04-2).
  const [operator, setOperatorValue] = useState(() =>
    !('operator' in initConditions)
      ? '>'
      : RULE_OPERATORS.includes(initConditions.operator)
        ? initConditions.operator
        : '',
  );
  const [threshold, setThresholdValue] = useState(String(initConditions.value ?? ''));
  const [eventType, setEventTypeValue] = useState(initConditions.event_type || '');
  // A stored pattern without a count of its own is counted from 1 by the worker; a new
  // rule starts at 3. A count stored as null shows empty: one must be entered to change it.
  const [minCount, setMinCountValue] = useState(
    initConditions.min_count === null && 'min_count' in initConditions
      ? ''
      : String(initConditions.min_count ?? (initialData ? 1 : 3)),
  );
  // A pattern without a window of its own counts over its check interval, as the interval is saved: the field shows
  // that and follows the interval until a window is typed. One stored as null is not counted at all: it shows empty.
  const inheritsWindow =
    !!initialData && initialData.rule_type === ruleType && !('time_window_seconds' in initConditions);
  const sameInterval =
    Number.isNaN(whole(checkInterval)) || whole(checkInterval) === initialData?.check_interval_seconds;
  const inheritedWindow = String(
    sameInterval ? (initialData?.check_interval_seconds ?? 300) : savedInterval(checkInterval),
  );
  const [typedWindow, setTimeWindowValue] = useState(
    initConditions.time_window_seconds === null
      ? ''
      : String(initConditions.time_window_seconds ?? initialData?.check_interval_seconds ?? 300),
  );
  const [stdDevThreshold, setStdDevThresholdValue] = useState(
    String(initConditions.std_dev_threshold ?? 3),
  );
  const timeWindow =
    inheritsWindow && !touchedConditions.has('time_window_seconds') ? inheritedWindow : typedWindow;
  const setMetric = touched('metric', setMetricValue);
  const setOperator = touched('operator', setOperatorValue);
  const setThreshold = touched('value', setThresholdValue);
  const setEventType = touched('event_type', setEventTypeValue);
  const setMinCount = touched('min_count', setMinCountValue);
  const setTimeWindow = touched('time_window_seconds', setTimeWindowValue);
  const setStdDevThreshold = touched('std_dev_threshold', setStdDevThresholdValue);
  // What each condition field shows now, and showed when the form opened. A field changed
  // and put back to what it showed (as the value it saves: 090 is 90) is no change, and
  // the stored condition is kept as stored: a threshold stored as the text "90" stays text
  // (the event fallback compares text and numbers apart), a window stored as null or never
  // stored stays so, a default the worker reads (a count of 1, a deviation of 3, ">")
  // stays absent.
  const shownNow: Record<string, string> = {
    metric,
    operator,
    value: threshold,
    event_type: eventType,
    min_count: minCount,
    time_window_seconds: timeWindow,
    std_dev_threshold: stdDevThreshold,
  };
  const [shownAtOpen] = useState(() => shownNow);
  const readAs: Record<string, (raw: string) => number> = {
    value: decimal,
    min_count: whole,
    time_window_seconds: whole,
    std_dev_threshold: decimal,
  };
  const asOpened = (key: string) => {
    const read = readAs[key];
    if (!read) return shownNow[key] === shownAtOpen[key];
    const now = read(shownNow[key]);
    // An inherited window is the interval of now, not the one the form opened with: that one typed again after the
    // interval changed is a window of its own.
    const then = read(key === 'time_window_seconds' && inheritsWindow ? inheritedWindow : shownAtOpen[key]);
    if (Number.isNaN(now) || Number.isNaN(then)) {
      // A field that reads as no number is as it opened only with the text it opened
      // with: another one (a window of 60.5 s changed to 120.5) is a change and goes
      // through the checks. One that opened past what JavaScript
      // holds exactly opened rounded (2^53 + 1 stored shows as 2^53): typed back, it is a
      // change and goes through the checks, which refuse it (read as unchanged, the stored
      // number stayed while the form showed another).
      if (Math.abs(Number(shownAtOpen[key])) > Number.MAX_SAFE_INTEGER) return false;
      return shownNow[key] === shownAtOpen[key];
    }
    return now === then;
  };
  // Saved with its own type: only the condition fields changed are written (and checked).
  // A new rule, or one changed to another type, is written from every field shown.
  const sameType = !!initialData && initialData.rule_type === ruleType;
  const writes = (key: string) => !sameType || (touchedConditions.has(key) && !asOpened(key));

  // Notification channels
  const [channels, setChannels] = useState<Record<string, { enabled: boolean; config: Record<string, any> }>>(
    () => {
      const existing = initialData?.notification_channels || {};
      const result: Record<string, { enabled: boolean; config: Record<string, any> }> = {};
      for (const ch of ['email', 'slack', 'sms', 'webhook', 'teams', 'in_app']) {
        const stored = existing[ch];
        result[ch] = {
          enabled: ch in existing && stored?.enabled !== false,
          // Settings only from a stored object: the API takes any value for a channel, and
          // one stored as text ("#noc") threw once a setting was compared.
          // Untouched, it is saved as stored.
          config: stored && typeof stored === 'object' && !Array.isArray(stored) ? stored : {},
        };
      }
      return result;
    }
  );
  // Channels the user switched or edited. Every other stored channel is saved exactly as
  // it was stored, including one this form does not show.
  const [touchedChannels, setTouchedChannels] = useState<ReadonlySet<string>>(() => new Set());
  // A channel switched or edited and put back as it opened is no change: it is saved as
  // stored (switched on and off again, a stored channel that was off lost its settings).
  const [channelsAtOpen] = useState(() => channels);
  // A setting is compared as the form shows it (``shownChannelSetting``): one the stored
  // channel did not have shows as nothing, and typed and erased again it is no
  // change (a setting typed and erased dropped a stored channel that was off);
  // a stored list shows as its entries joined.
  const sameSetting = (now: unknown, then: unknown) =>
    JSON.stringify(now) === JSON.stringify(then) || shownChannelSetting(now) === shownChannelSetting(then);
  const settingKeys = (now: Record<string, any>, then: Record<string, any>) => [
    ...new Set([...Object.keys(now), ...Object.keys(then)]),
  ];
  const sameSettings = (now: Record<string, any> = {}, then: Record<string, any> = {}) =>
    settingKeys(now, then).every((key) => sameSetting(now[key], then[key]));
  // A changed channel's settings: each one as it opened is saved as stored (a stored list
  // typed back is still the list, a setting it lacked typed and erased is still
  // absent), each other one as the form holds it. Copied whole once any setting changed,
  // a list typed back went out as one string (G04-1).
  const changedSettings = (now: Record<string, any> = {}, then: Record<string, any> = {}) => {
    const settings: Record<string, any> = {};
    for (const key of settingKeys(now, then)) {
      if (!sameSetting(now[key], then[key])) settings[key] = now[key];
      else if (then && typeof then === 'object' && key in then) settings[key] = then[key];
    }
    return settings;
  };
  const channelChanged = (ch: string) =>
    touchedChannels.has(ch) &&
    (channels[ch]?.enabled !== channelsAtOpen[ch]?.enabled ||
      !sameSettings(channels[ch]?.config, channelsAtOpen[ch]?.config));
  const touchChannel = (ch: string) =>
    setTouchedChannels((prev) => (prev.has(ch) ? prev : new Set(prev).add(ch)));

  const toggleChannel = (ch: string) => {
    touchChannel(ch);
    setChannels((prev) => ({
      ...prev,
      [ch]: { ...prev[ch], enabled: !prev[ch].enabled },
    }));
  };

  const updateChannelConfig = (ch: string, key: string, value: any) => {
    touchChannel(ch);
    setChannels((prev) => ({
      ...prev,
      [ch]: { ...prev[ch], config: { ...prev[ch].config, [key]: value } },
    }));
  };

  // Every number the rule type uses must be a number: a blank or a typo was saved as null
  // (a threshold) or replaced by a default (a cooldown).
  const isWhole = (raw: string) => Number.isFinite(whole(raw));
  const isDecimal = (raw: string) => Number.isFinite(decimal(raw));
  const numbersMissing =
    ![checkInterval, cooldown, dedupeWindow].every(isWhole) ||
    // An interval is saved rounded up to whole minutes: one under a second is refused
    // here, as the API refuses it (-60 was saved as 60).
    whole(checkInterval) < 1 ||
    // Out of the API's range it answered 422 after the save. An older rule's own value is
    // not sent again until it is changed.
    (whole(dedupeWindow) !== initialData?.dedupe_window_seconds &&
      (whole(dedupeWindow) < DEDUPE_MIN || whole(dedupeWindow) > DEDUPE_MAX)) ||
    (ruleType === 'threshold' &&
      !((!writes('value') || isDecimal(threshold)) && isWhole(forDuration))) ||
    // The API takes a pattern's count from 1 to a million and its window from 1 s to a
    // day. A count stored above a million is refused with any condition sent (the stored
    // ones go with it), so it is corrected first.
    (ruleType === 'pattern' &&
      whole(minCount) > PATTERN_COUNT_LIMIT &&
      (writes('min_count') || [...touchedConditions].some(writes))) ||
    (ruleType === 'pattern' &&
      !(
        (!writes('min_count') || whole(minCount) >= 1) &&
        (!writes('time_window_seconds') || (whole(timeWindow) >= 1 && whole(timeWindow) <= 86400))
      )) ||
    (ruleType === 'anomaly' && !(!writes('std_dev_threshold') || isDecimal(stdDevThreshold))) ||
    // A rule written with no operator the worker takes (one stored as null or "=", the rule
    // changed to a threshold rule) is refused here, as the worker refuses it. A threshold
    // condition written sends the stored operator with it, so an edit of the threshold
    // alone is refused too until an operator is chosen.
    // An edit of another type's field, left behind by a type switch, writes nothing
    // here and refuses nothing.
    (ruleType === 'threshold' &&
      ['metric', 'operator', 'value'].some(writes) &&
      !RULE_OPERATORS.includes(operator));

  // The rule as the form holds it now.
  const bodyNow = (): AlertRuleCreate => {
    // A rule of the same type keeps the conditions this form does not show (an anomaly's
    // baseline window, for one) and the ones the user did not touch, as stored.
    const conditions: Record<string, any> = sameType ? { ...initConditions } : {};
    const put = (key: string, value: unknown) => {
      if (writes(key)) conditions[key] = value;
    };
    if (ruleType === 'threshold') {
      put('metric', metric);
      put('operator', operator);
      put('value', decimal(threshold));
    } else if (ruleType === 'pattern') {
      put('event_type', eventType);
      put('min_count', whole(minCount));
      // A window it never had stays absent while the field holds the interval it was
      // shown as (the window it inherits, ``writes``): saved as a window of its own, a
      // later interval change left the rule counting over the old one.
      put('time_window_seconds', whole(timeWindow));
    } else if (ruleType === 'anomaly') {
      // Backend evaluate_anomaly_rule z-scores this metric against its
      // recent baseline in analytics.metric_data and fires when the
      // latest sample deviates by more than std_dev_threshold sigmas
      // (3 when it is not above 0).
      put('metric', metric);
      put('std_dev_threshold', decimal(stdDevThreshold));
    }

    // Build notification_channels: stored channels the user did not touch as stored, the
    // ones switched on or edited with what the form holds, the ones switched off left out.
    const notifChannels: Record<string, any> = {};
    for (const [ch, cfg] of Object.entries(initialData?.notification_channels || {})) {
      if (!channelChanged(ch)) notifChannels[ch] = cfg;
    }
    for (const [ch, cfg] of Object.entries(channels)) {
      if (channelChanged(ch) && cfg.enabled) {
        const settings = changedSettings(cfg.config, channelsAtOpen[ch]?.config);
        // Switched on here, the channel says so; left on, ``enabled`` stays as stored: one
        // stored without it opens on, and an edit of another setting added it.
        if (cfg.enabled !== channelsAtOpen[ch]?.enabled) settings.enabled = true;
        notifChannels[ch] = settings;
      }
    }

    return {
      name: name.trim(),
      description: initialData ? changedDescription(description, initialData.description) : description || undefined,
      rule_type: ruleType,
      severity,
      scope,
      conditions,
      auto_resolve: autoResolve,
      notify_on_resolve: notifyOnResolve,
      notification_channels: notifChannels,
      // Rules are checked once a minute: an interval entered is saved in whole minutes (an
      // older rule's 90 s is kept until the interval is changed: an edit sends only what
      // changed). A held duration applies to threshold rules only.
      check_interval_seconds: savedInterval(checkInterval),
      for_duration_seconds: ruleType === 'threshold' ? whole(forDuration) : 0,
      cooldown_seconds: whole(cooldown),
      dedupe_window_seconds: whole(dedupeWindow),
      // Cleared tags are sent as none: left out, the stored tags stayed.
      // Tags typed and not yet added are sent too.
      tags: [...tagList, ...typedTags(tagDraft)],
    };
  };
  // The rule as the form opened with it: an edit sends only what differs from it, so a
  // field the user did not touch keeps what is stored (an older 90 s interval, a tag
  // with a comma in it, a change another operator saved while this form was open).
  const [opened] = useState(bodyNow);
  // The timing fields as the form opened them, as typed: the snapshot above holds them
  // as they would be saved, so an older 90 s interval opens as 120 and a pattern's
  // stored duration as 0, and a value typed over them that matched was dropped (a 120
  // left 90 stored; a 0 for the new threshold left the old duration).
  const [openedTiming] = useState(() => ({ checkInterval, forDuration }));

  const handleSubmit = () => {
    if (numbersMissing) return;
    const body = bodyNow();
    const changed = changedFrom(opened, body);
    // Compared as the numbers they are, not as typed: an older 90 s interval typed again
    // as 090 was sent as 120, and a pattern counting over its interval restarted its
    // count, a burst waiting to be reported lost.
    if (whole(checkInterval) !== whole(openedTiming.checkInterval)) {
      changed.check_interval_seconds = body.check_interval_seconds;
    }
    // Only for a threshold: a duration typed while the type was threshold, then the type
    // put back to pattern, sent 0 and cleared the stored duration;
    // a change of type sends what it changes through the snapshot above.
    if (whole(forDuration) !== whole(openedTiming.forDuration) && body.rule_type === 'threshold') {
      changed.for_duration_seconds = body.for_duration_seconds;
    }
    onSubmit(body, changed);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            {t('AlertRulesPage.form.dialogDescription')}
          </DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); handleSubmit(); }}>

        {pausedReason && (
          <div role="status" className="rounded-lg border border-warning/30 bg-warning/5 px-4 py-3 text-sm flex items-start gap-2">
            <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0 text-warning" aria-hidden />
            <span>
              {t(
                initialData && pausedByItsConditions(initialData)
                  ? 'AlertRulesPage.paused.bannerConditions'
                  : 'AlertRulesPage.paused.banner',
                { reason: pausedReason },
              )}
            </span>
          </div>
        )}

        <div className="space-y-6">
          {/* ── Basic Info ── */}
          <div className="space-y-4">
            <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wider">
              {t('AlertRulesPage.form.basicInformation')}
            </h3>
            <div>
              <Label>{t('AlertRulesPage.form.ruleName')}</Label>
              <Input aria-required="true" aria-label={t('AlertRulesPage.form.ruleName')} value={name} onChange={(e) => setName(e.target.value)} placeholder={t('AlertRulesPage.form.ruleNamePlaceholder')} />
            </div>
            <div>
              <Label>{t('AlertRulesPage.form.description')}</Label>
              <Textarea aria-label={t('AlertRulesPage.form.description')}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder={t('AlertRulesPage.form.descriptionPlaceholder')}
                rows={2}
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
              <div>
                <Label>{t('AlertRulesPage.form.type')}</Label>
                <Select value={ruleType} onValueChange={setRuleType}>
                  <SelectTrigger aria-label={t('AlertRulesPage.form.type')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="threshold">{t('AlertRulesPage.ruleTypes.threshold')}</SelectItem>
                    <SelectItem value="pattern">{t('AlertRulesPage.ruleTypes.pattern')}</SelectItem>
                    {/* Anomaly detection is now wired in the backend evaluator
                        (services/alert_rules.py evaluate_anomaly_rule): it
                        z-scores the configured metric against its recent
                        baseline in analytics.metric_data. */}
                    <SelectItem value="anomaly">{t('AlertRulesPage.ruleTypes.anomaly')}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div>
                <Label>{t('AlertRulesPage.form.severity')}</Label>
                {/* Backend severity pattern is ^(info|warning|critical)$;
                    low/high previously round-tripped to a 422 on submit. */}
                <Select value={severity} onValueChange={setSeverity}>
                  <SelectTrigger aria-label={t('AlertRulesPage.form.severity')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="info">{t('AlertRulesPage.severities.info')}</SelectItem>
                    <SelectItem value="warning">{t('AlertRulesPage.severities.warning')}</SelectItem>
                    <SelectItem value="critical">{t('AlertRulesPage.severities.critical')}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div>
                <Label>{t('AlertRulesPage.form.scope')}</Label>
                <Select value={scope} onValueChange={setScope}>
                  <SelectTrigger aria-label={t('AlertRulesPage.form.scope')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {/* The form names no sites, devices or groups, and a rule for one
                        that names none was saved and never fired: it offers the
                        organization, and keeps the scope a rule made through the API has. */}
                    <SelectItem value="organization">{t('AlertRulesPage.scopes.organization')}</SelectItem>
                    {initialData?.scope && initialData.scope !== 'organization' && (
                      <SelectItem value={initialData.scope}>
                        {t(`AlertRulesPage.scopes.${initialData.scope === 'device_group' ? 'deviceGroup' : initialData.scope}`)}
                      </SelectItem>
                    )}
                  </SelectContent>
                </Select>
              </div>
            </div>
          </div>

          <Separator />

          {/* ── Conditions ── */}
          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wider">
              {t('AlertRulesPage.form.conditions')}
            </h3>

            {ruleType === 'threshold' && (
              <div className="p-4 border rounded-lg space-y-3 bg-muted/30">
                <div>
                  <Label>{t('AlertRulesPage.form.metric')}</Label>
                  <Input aria-label={t('AlertRulesPage.form.metric')} value={metric} onChange={(e) => setMetric(e.target.value)} placeholder={t('AlertRulesPage.form.metricThresholdPlaceholder')} />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <Label>{t('AlertRulesPage.form.operator')}</Label>
                    <Select value={operator} onValueChange={setOperator}>
                      <SelectTrigger aria-label={t('AlertRulesPage.form.operator')}><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value=">">{'>'} {t('AlertRulesPage.operators.greaterThan')}</SelectItem>
                        <SelectItem value=">=">{'≥'} {t('AlertRulesPage.operators.greaterOrEqual')}</SelectItem>
                        <SelectItem value="<">{'<'} {t('AlertRulesPage.operators.lessThan')}</SelectItem>
                        <SelectItem value="<=">{'≤'} {t('AlertRulesPage.operators.lessOrEqual')}</SelectItem>
                        <SelectItem value="==">{'='} {t('AlertRulesPage.operators.equal')}</SelectItem>
                        <SelectItem value="!=">{'≠'} {t('AlertRulesPage.operators.notEqual')}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div>
                    <Label>{t('AlertRulesPage.form.thresholdValue')}</Label>
                    <Input aria-label={t('AlertRulesPage.form.thresholdValue')} type="number" value={threshold} onChange={(e) => setThreshold(e.target.value)} placeholder="90" />
                  </div>
                </div>
              </div>
            )}

            {ruleType === 'pattern' && (
              <div className="p-4 border rounded-lg space-y-3 bg-muted/30">
                <div>
                  <Label>{t('AlertRulesPage.form.eventType')}</Label>
                  <Input aria-label={t('AlertRulesPage.form.eventType')} value={eventType} onChange={(e) => setEventType(e.target.value)} placeholder={t('AlertRulesPage.form.eventTypePlaceholder')} list="countable-events" aria-describedby="countable-events-hint" />
                  <datalist id="countable-events">
                    {COUNTABLE_EVENTS.map((event) => <option key={event} value={event} />)}
                  </datalist>
                  <p id="countable-events-hint" className="mt-1 text-xs text-muted-foreground break-words">
                    {t('AlertRulesPage.form.eventTypeHint', { events: COUNTABLE_EVENTS.join(', ') })}
                  </p>
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <Label>{t('AlertRulesPage.form.minimumCount')}</Label>
                    <Input aria-label={t('AlertRulesPage.form.minimumCount')} type="number" min={1} max={PATTERN_COUNT_LIMIT} value={minCount} onChange={(e) => setMinCount(e.target.value)} placeholder="3" />
                  </div>
                  <div>
                    <Label>{t('AlertRulesPage.form.timeWindow')}</Label>
                    <Input aria-label={t('AlertRulesPage.form.timeWindow')} type="number" min={1} max={86400} value={timeWindow} onChange={(e) => setTimeWindow(e.target.value)} placeholder="300" />
                  </div>
                </div>
              </div>
            )}

            {ruleType === 'anomaly' && (
              <div className="p-4 border rounded-lg bg-muted/30">
                <p className="text-sm text-muted-foreground">
                  {t('AlertRulesPage.form.anomalyDescription')}
                </p>
                <div className="mt-3 grid grid-cols-2 gap-3">
                  <div>
                    <Label>{t('AlertRulesPage.form.metric')}</Label>
                    <Input aria-label={t('AlertRulesPage.form.metric')} value={metric} onChange={(e) => setMetric(e.target.value)} placeholder={t('AlertRulesPage.form.metricAnomalyPlaceholder')} />
                  </div>
                  <div>
                    <Label>{t('AlertRulesPage.form.thresholdValue')}</Label>
                    <Input aria-label={t('AlertRulesPage.form.thresholdValue')}
                      type="number"
                      min="0"
                      step="0.5"
                      value={stdDevThreshold}
                      onChange={(e) => setStdDevThreshold(e.target.value)}
                      placeholder="3"
                    />
                  </div>
                </div>
              </div>
            )}
          </div>

          <Separator />

          {/* ── Timing ── */}
          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wider">
              {t('AlertRulesPage.form.timingBehavior')}
            </h3>
            <div className="-mb-3 grid grid-cols-2 gap-x-3">
              <div className="field-cell">
                <Label>{t('AlertRulesPage.form.checkInterval')}</Label>
                <Input aria-label={t('AlertRulesPage.form.checkInterval')} type="number" min={60} step={60} value={checkInterval} onChange={(e) => setCheckInterval(e.target.value)} placeholder="180" />
                <p className="mb-3 mt-1 text-xs text-muted-foreground">{t('AlertRulesPage.form.checkIntervalHint')}</p>
              </div>
              {ruleType === 'threshold' && (
                <div className="field-cell">
                  <Label>{t('AlertRulesPage.form.forDuration')}</Label>
                  <Input aria-label={t('AlertRulesPage.form.forDuration')} type="number" min={0} value={forDuration} onChange={(e) => setForDuration(e.target.value)} placeholder="0" />
                  <p className="mb-3 mt-1 text-xs text-muted-foreground">{t('AlertRulesPage.form.forDurationHint')}</p>
                </div>
              )}
              <div className="field-cell">
                <Label>{t('AlertRulesPage.form.cooldown')}</Label>
                <Input aria-label={t('AlertRulesPage.form.cooldown')} type="number" min={0} value={cooldown} onChange={(e) => setCooldown(e.target.value)} placeholder="300" />
                <p className="mb-3 mt-1 text-xs text-muted-foreground">{t('AlertRulesPage.form.cooldownHint')}</p>
              </div>
              <div className="field-cell">
                <Label>{t('AlertRulesPage.form.dedupeWindow')}</Label>
                <Input aria-label={t('AlertRulesPage.form.dedupeWindow')} type="number" min={DEDUPE_MIN} max={DEDUPE_MAX} value={dedupeWindow} onChange={(e) => setDedupeWindow(e.target.value)} placeholder="3600" />
                <p className="mb-3 mt-1 text-xs text-muted-foreground">{t('AlertRulesPage.form.dedupeWindowHint')} · {t('AlertRulesPage.form.dedupeWindowRange')}</p>
              </div>
            </div>
            <div className="flex items-center gap-4">
              <div className="flex items-center gap-2">
                <Switch aria-label={t('AlertRulesPage.form.autoResolve')} checked={autoResolve} onCheckedChange={setAutoResolve} />
                <Label className="cursor-pointer">{t('AlertRulesPage.form.autoResolve')}</Label>
              </div>
              <div className="flex items-center gap-2">
                <Switch aria-label={t('AlertRulesPage.form.notifyOnResolve')} checked={notifyOnResolve} onCheckedChange={setNotifyOnResolve} />
                <Label className="cursor-pointer">{t('AlertRulesPage.form.notifyOnResolve')}</Label>
              </div>
            </div>
          </div>

          <Separator />

          {/* ── Notification Channels ── */}
          <div className="space-y-4">
            <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wider">
              {t('AlertRulesPage.form.notificationChannels')}
            </h3>
            <p className="text-sm text-muted-foreground">
              {t('AlertRulesPage.form.notificationChannelsHint')}
            </p>

            <div className="space-y-3">
              {/* Email */}
              <ChannelConfigCard
                channel="email"
                label={t('AlertRulesPage.channels.email')}
                icon={Mail}
                enabled={channels.email?.enabled}
                onToggle={() => toggleChannel('email')}
                hasProviders={hasProvider('email')}
              >
                <div>
                  <Label>{t('AlertRulesPage.form.recipients')}</Label>
                  <Input inputMode="email" aria-label={t('AlertRulesPage.form.recipients')}
                    value={shownChannelSetting(channels.email?.config?.recipients)}
                    onChange={(e) => updateChannelConfig('email', 'recipients', e.target.value)}
                    placeholder="ops@example.com, devops@example.com"
                  />
                </div>
              </ChannelConfigCard>

              {/* Slack */}
              <ChannelConfigCard
                channel="slack"
                label={t('AlertRulesPage.channels.slack')}
                icon={Hash}
                enabled={channels.slack?.enabled}
                onToggle={() => toggleChannel('slack')}
                hasProviders={hasProvider('slack')}
              >
                <div>
                  <Label>{t('AlertRulesPage.form.slackChannel')}</Label>
                  <Input aria-label={t('AlertRulesPage.form.slackChannel')}
                    value={shownChannelSetting(channels.slack?.config?.channel)}
                    onChange={(e) => updateChannelConfig('slack', 'channel', e.target.value)}
                    placeholder="#alerts or #incident-room"
                  />
                </div>
              </ChannelConfigCard>

              {/* SMS */}
              <ChannelConfigCard
                channel="sms"
                label={t('AlertRulesPage.channels.sms')}
                icon={Phone}
                enabled={channels.sms?.enabled}
                onToggle={() => toggleChannel('sms')}
                hasProviders={hasProvider('sms')}
              >
                <div>
                  <Label>{t('AlertRulesPage.form.phoneNumbers')}</Label>
                  <Input inputMode="tel" aria-label={t('AlertRulesPage.form.phoneNumbers')}
                    value={shownChannelSetting(channels.sms?.config?.phone_numbers)}
                    onChange={(e) => updateChannelConfig('sms', 'phone_numbers', e.target.value)}
                    placeholder="+1234567890, +9876543210"
                  />
                </div>
              </ChannelConfigCard>

              {/* Webhook */}
              <ChannelConfigCard
                channel="webhook"
                label={t('AlertRulesPage.channels.webhook')}
                icon={Webhook}
                enabled={channels.webhook?.enabled}
                onToggle={() => toggleChannel('webhook')}
                hasProviders={hasProvider('webhook')}
              >
                {/* The provider holds the URL, the method, the secret and the headers: the server
                    reads none of them from a rule. */}
                <p className="text-sm text-muted-foreground">{t('AlertRulesPage.form.providerAddressHint')}</p>
              </ChannelConfigCard>

              {/* Teams */}
              <ChannelConfigCard
                channel="teams"
                label={t('AlertRulesPage.channels.teams')}
                icon={MessageSquare}
                enabled={channels.teams?.enabled}
                onToggle={() => toggleChannel('teams')}
                hasProviders={hasProvider('teams')}
              >
                <p className="text-sm text-muted-foreground">{t('AlertRulesPage.form.providerAddressHint')}</p>
              </ChannelConfigCard>

              {/* In-App */}
              <ChannelConfigCard
                channel="in_app"
                label={t('AlertRulesPage.channels.inAppNotifications')}
                icon={Bell}
                enabled={channels.in_app?.enabled}
                onToggle={() => toggleChannel('in_app')}
                hasProviders={true}
              >
                <p className="text-sm text-muted-foreground">
                  {t('AlertRulesPage.form.inAppHint')}
                </p>
              </ChannelConfigCard>
            </div>
          </div>

          <Separator />

          {/* ── Tags ── */}
          <div>
            <Label>{t('AlertRulesPage.form.tags')}</Label>
            {tagList.length > 0 && (
              <div className="mt-2 mb-2 flex flex-wrap gap-1.5">
                {tagList.map((tag, index) => (
                  <Badge key={`${index}:${tag}`} variant="secondary" className="gap-1">
                    <span className="whitespace-pre">{tag}</span>
                    <button
                      type="button"
                      aria-label={t('AlertRulesPage.form.removeTag', { tag })}
                      onClick={() => setTagList((list) => list.filter((_, at) => at !== index))}
                      className="rounded-sm text-muted-foreground hover:text-foreground"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </Badge>
                ))}
              </div>
            )}
            <Input aria-label={t('AlertRulesPage.form.tags')}
              value={tagDraft}
              onChange={(e) => setTagDraft(e.target.value)}
              onKeyDown={(e) => {
                // Not while an input method composes: its Enter confirms the text.
                if (e.key === 'Enter' && !e.nativeEvent.isComposing) {
                  e.preventDefault();
                  addTypedTags();
                }
              }}
              placeholder="network, critical-path, production"
            />
          </div>
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            {t('AlertRulesPage.actions.cancel')}
          </Button>
          <Button type="submit" disabled={!name.trim() || isPending || numbersMissing}>
            {isPending ? t('AlertRulesPage.actions.saving') : initialData ? t('AlertRulesPage.actions.updateRule') : t('AlertRulesPage.actions.createRule')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ═════════════════════════════════════════════════════════════════════════
//  Channel Configuration Card
// ═════════════════════════════════════════════════════════════════════════

function ChannelConfigCard({
  channel,
  label,
  icon: Icon,
  enabled,
  onToggle,
  hasProviders,
  children,
}: {
  channel: string;
  label: string;
  icon: React.ElementType;
  enabled: boolean;
  onToggle: () => void;
  hasProviders: boolean;
  children: React.ReactNode;
}) {
  const { t } = useTranslation('enterprise');
  return (
    <div className={`border rounded-lg transition-colors ${enabled ? 'border-primary/40 bg-primary/5' : ''}`}>
      <div className="flex items-center justify-between p-3">
        <div className="flex items-center gap-3">
          <Icon className={`h-5 w-5 ${enabled ? 'text-primary' : 'text-muted-foreground'}`} />
          <div>
            <span className="font-medium text-sm">{label}</span>
            {!hasProviders && channel !== 'in_app' && (
              <p className="text-xs text-warning">{t('AlertRulesPage.form.noProviderConfigured')}</p>
            )}
          </div>
        </div>
        <Switch aria-label={t('common:enableNamed', { name: label })} checked={enabled} onCheckedChange={onToggle} />
      </div>
      {enabled && (
        <div className="px-3 pb-3 space-y-3 border-t pt-3">
          {children}
        </div>
      )}
    </div>
  );
}

// ═════════════════════════════════════════════════════════════════════════
//  Alert Detail Dialog
// ═════════════════════════════════════════════════════════════════════════

function AlertDetailDialog({
  alert,
  mayUpdate,
  onClose,
  onAcknowledge,
  onResolve,
}: {
  alert: AlertInstance | null;
  mayUpdate: boolean;
  onClose: () => void;
  onAcknowledge: (id: string) => void;
  onResolve: (id: string) => void;
}) {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation(['enterprise', 'alerts']);
  if (!alert) return null;

  return (
    <Dialog open={!!alert} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-w-lg max-h-[80vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <StatusBadge variant={SEVERITY_VARIANT[alert.severity] || 'severity_info'}>{statusText(t, alert.severity)}</StatusBadge>
            {alert.title}
          </DialogTitle>
          <DialogDescription>
            {formatDateTime(new Date(alert.fired_at), 'dateTime')} -{' '}
            {relativeTime(new Date(alert.fired_at), { style: 'long' })}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 text-sm">
            <AlertSubject alert={alert} />
            <div>
              <Label className="text-muted-foreground">{t('AlertRulesPage.detail.status')}</Label>
              <p className="mt-1">{alert.still_to_settle ? t('alerts:AlertsPage.status.still_to_settle') : statusText(t, shownAlertStatus(alert))}</p>
            </div>
            <div>
              <Label className="text-muted-foreground">{t('AlertRulesPage.detail.occurrences')}</Label>
              <p className="mt-1 font-mono">{alert.occurrence_count}</p>
            </div>
            <div>
              <Label className="text-muted-foreground">{t('AlertRulesPage.detail.notificationsSent')}</Label>
              <p className="mt-1 font-mono">{alert.notifications_sent}</p>
            </div>
            {alert.last_notified_at && isValid(new Date(alert.last_notified_at)) && (
              <div>
                <Label className="text-muted-foreground">{t('AlertRulesPage.detail.lastNotified')}</Label>
                <p className="mt-1">{formatDateTime(new Date(alert.last_notified_at), 'dateTime')}</p>
              </div>
            )}
            {alert.acknowledged_at && isValid(new Date(alert.acknowledged_at)) && (
              <div>
                <Label className="text-muted-foreground">{t('AlertRulesPage.detail.acknowledged')}</Label>
                <p className="mt-1">{formatDateTime(new Date(alert.acknowledged_at), 'dateTime')}</p>
              </div>
            )}
            {alert.resolved_at && isValid(new Date(alert.resolved_at)) && (
              <div>
                <Label className="text-muted-foreground">{t('AlertRulesPage.detail.resolved')}</Label>
                <p className="mt-1">{formatDateTime(new Date(alert.resolved_at), 'dateTime')}</p>
              </div>
            )}
          </div>

          <StillToSettleNote alert={alert} />

          {alert.message && (
            <div>
              <Label className="text-muted-foreground">{t('AlertRulesPage.detail.message')}</Label>
              <p className="mt-1 text-sm">{alert.message}</p>
            </div>
          )}

          {alert.tags && alert.tags.length > 0 && (
            <div>
              <Label className="text-muted-foreground">{t('AlertRulesPage.detail.tags')}</Label>
              <div className="flex flex-wrap gap-1 mt-1">
                {alert.tags.map((tag) => (
                  <Badge key={tag} variant="outline">{tag}</Badge>
                ))}
              </div>
            </div>
          )}

          {Object.keys(alert.details || {}).length > 0 && (
            <div>
              <Label className="text-muted-foreground">{t('AlertRulesPage.detail.details')}</Label>
              <div className="mt-1"><ObjectView value={alert.details} /></div>
            </div>
          )}
        </div>

        <DialogFooter className="gap-2">
          {alert.status === 'firing' && (
            <Button variant="outline" size="sm" disabled={!mayUpdate} onClick={() => onAcknowledge(alert.id)}>
              <Check className="h-4 w-4 mr-2" />
              {t('AlertRulesPage.actions.acknowledge')}
            </Button>
          )}
          {canResolveAlert(alert) && (
            <Button size="sm" disabled={!mayUpdate} onClick={() => onResolve(alert.id)}>
              <CheckCircle className="h-4 w-4 mr-2" />
              {t('AlertRulesPage.actions.resolve')}
            </Button>
          )}
          <Button variant="ghost" size="sm" onClick={onClose}>
            {t('AlertRulesPage.actions.close')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
