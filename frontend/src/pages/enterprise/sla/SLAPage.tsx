/* eslint-disable @typescript-eslint/no-explicit-any */
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState, useMemo, useCallback } from 'react';
import { SLAReportsPanel } from './SLAReportsPanel';
import { ComplianceGauge, complianceVariant, formatCompliance } from './SLACompliance';
import { useTranslation } from 'react-i18next';
import { useParams, useNavigate } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import { slaApi, type SLAPolicy, type SLABreach } from '@/lib/api';
import { LostAuthorBadge } from '@/components/auth/LostAuthorBadge';
import { useMayWrite, useMayWriteAt, useSiteLimited, ViewOnlyNote } from '@/components/auth/writeAccess';
import { PageHeader, PageToolbar } from '@/components/layout';
import { StatsGrid } from '@/components/ui/stats-grid';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { StatusBadge, type StatusVariant } from '@/components/ui/status-indicator';
import { TypeBadge } from '@/components/ui/type-badge';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import { SearchBar } from '@/components/ui/search-bar';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Tabs, TabsContent, TabsList, TabsTrigger, TabCount } from '@/components/ui/tabs';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Skeleton } from '@/components/ui/skeleton';
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from '@/components/ui/dialog';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { FormDialog } from '@/components/ui/form-dialog';
import { FormControl, FormField, FormItem, FormLabel, FormMessage } from '@/components/ui/form';
import { z } from 'zod';
import {
  AlertTriangle,
  Eye,
  Gauge,
  Plus,
  RefreshCw,
  Shield,
  XCircle,
  Trash2,
  Settings,
  Check,
} from 'lucide-react';
import { failureText, useBulkRun } from '@/hooks/useBulkRun';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { getApiErrorMessage } from '@/lib/api/errors';
import { formatDateTime } from '@/lib/formatLocale';
import { formatDecimal, formatPercent } from '@/lib/number';
import { pressable, PRESSABLE_FOCUS } from '@/lib/pressable';
import { cn } from '@/lib/utils';
import { useModuleOff } from '@/hooks/useModules';
import { useRememberedState } from '@/hooks/useRememberedState';
import { keyLabel, statusText } from '@/lib/statusText';
import { ListCapNote } from '@/components/ui/list-cap-note';
import { DateTimeText } from '@/components/ui/date-time-text';
import { ScopeTargetSelect } from '../components/ScopeTargetSelect';
import { severityRank } from '../components/severityRank';

const SEVERITY_VARIANT: Record<string, StatusVariant> = {
  critical: 'severity_critical',
  // SLA breaches are emitted as either "warning" or "critical"
  // (SLABreachSeverity). "warning" is the lower-but-still-significant tier
  // below critical, so render it amber/high rather than falling through to
  // the misleading "Info" default.
  warning: 'severity_high',
  high: 'severity_high',
  medium: 'severity_medium',
  low: 'severity_low',
  info: 'severity_info',
};

const BREACH_STATUS_VARIANT: Record<string, StatusVariant> = {
  active: 'error',
  resolved: 'success',
  acknowledged: 'info',
};

const SLA_TABS = ['overview', 'policies', 'breaches', 'reports'] as const;

/** Threshold keys sla.py evaluates (its metric map); each has a label under SLAPage.metrics. */
const SLA_METRIC_KEYS = new Set([
  'health_score_min', 'uptime_percent_min', 'latency_ms_max', 'packet_loss_percent_max', 'client_satisfaction_min',
  'error_rate_max',
]);

const HEALTH = { field: 'health_min', key: 'health_score_min', label: 'SLAPage.form.healthScoreMin', hint: 'SLAPage.form.measuredHealth' } as const;
const UPTIME = { field: 'uptime_min', key: 'uptime_percent_min', label: 'SLAPage.form.uptimePercentMin', hint: 'SLAPage.form.measuredUptime' } as const;
/** The one threshold sla.py measures per scope (MEASURED_THRESHOLDS); it answers 422 to any other scope or threshold. */
const MEASURED: Record<string, typeof HEALTH | typeof UPTIME> = { organization: HEALTH, site: HEALTH, camera: UPTIME, nvr: UPTIME };
const POLICY_SCOPES = ['organization', 'site', 'camera', 'nvr'] as const;
/** The longest window the server takes: a day. */
const MAX_EVAL_MINUTES = 1440;

export default function SLAPage() {
  const { t } = useTranslation('enterprise');
  // A breach names the policy threshold it crossed (sla.py: the threshold key, e.g. latency_ms_max); unknown keys show
  // as words.
  const metricLabel = useCallback(
    (key: string) => (SLA_METRIC_KEYS.has(key) ? t(`SLAPage.metrics.${key}`) : keyLabel(key)),
    [t],
  );
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const POLICY_STATUS: Record<string, string> = {
    active: t('SLAPage.policyStatus.active'),
    disabled: t('SLAPage.policyStatus.disabled'),
    draft: t('SLAPage.policyStatus.draft'),
  };
  const BREACH_STATUS: Record<string, string> = {
    active: t('SLAPage.breaches.statusActive'),
    acknowledged: t('SLAPage.breaches.statusAcknowledged'),
    resolved: t('SLAPage.breaches.statusResolved'),
  };
  const policyStatusLabel = (s: string) => POLICY_STATUS[s] ?? s;
  const breachStatusLabel = (s: string) => BREACH_STATUS[s] ?? s;
  const SCOPE: Record<string, string> = {
    organization: t('SLAPage.form.scopeOptions.organization'),
    site: t('SLAPage.form.scopeOptions.site'),
    site_group: t('SLAPage.form.scopeOptions.siteGroup'),
    device_group: t('SLAPage.form.scopeOptions.deviceGroup'),
    ssid: t('SLAPage.form.scopeOptions.ssid'),
    camera: t('SLAPage.form.scopeOptions.camera'),
    nvr: t('SLAPage.form.scopeOptions.nvr'),
  };
  const scopeLabel = (s: string) => SCOPE[s] ?? s;
  // An organization policy has no target of its own.
  const scopeLine = (p: SLAPolicy) => (p.scope_name ? `${scopeLabel(p.scope)}: ${p.scope_name}` : scopeLabel(p.scope));
  const confirm = useConfirm();
  const navigate = useNavigate();
  const { tab: urlTab } = useParams<{ tab?: string }>();
  const activeTab = SLA_TABS.includes(urlTab as any) ? urlTab! : 'overview';
  const setActiveTab = (v: string) => navigate(v === 'overview' ? '/sla' : `/sla/${v}`, { replace: true });
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const [showCreateDialog, setShowCreateDialog] = useState(false);
  const [editPolicy, setEditPolicy] = useState<SLAPolicy | null>(null);
  const [selectedPolicy, setSelectedPolicy] = useState<SLAPolicy | null>(null);
  const [selectedPolicies, setSelectedPolicies] = useState<SLAPolicy[]>([]);
  const [selectedBreaches, setSelectedBreaches] = useState<SLABreach[]>([]);
  const [policySearch, setPolicySearch] = useState('');
  const [breachSearch, setBreachSearch] = useState('');
  const [breachStatus, setBreachStatus] = useRememberedState<string>('breachStatus', 'all');

  // The server's own rule for policies, breaches and an evaluation (sla.py). A report asks only for config:read.
  const mayWrite = useMayWrite('config:write');
  // A policy for one site takes "write" at that site as well. One for the organization, a site group or an SSID is of no
  // single site: an account limited to sites cannot make, change or delete it, nor acknowledge its breaches.
  const mayWriteAt = useMayWriteAt();
  const siteLimited = useSiteLimited();
  const mayChange = (row: { scope: string; scope_id: string | null }) =>
    ['organization', 'site_group', 'ssid'].includes(row.scope)
      ? mayWrite && !siteLimited
      : mayWriteAt('config:write', row.scope === 'site' ? row.scope_id : null);
  // Without the camera module there is no camera or recorder to choose: its list is refused.
  const camerasOff = useModuleOff('cameras');
  const policyScopes = POLICY_SCOPES.filter(
    (value) => !(siteLimited && value === 'organization') && !(camerasOff && (value === 'camera' || value === 'nvr')),
  );

  const summaryQuery = useQuery({
    queryKey: ['sla-summary', { siteId: selectedSiteId }],
    queryFn: () => slaApi.getSummary({ ...(selectedSiteId ? { site_id: selectedSiteId } : {}) }),
    refetchInterval: 30000,
  });

  const policiesQuery = useQuery({
    queryKey: ['sla-policies', { siteId: selectedSiteId }],
    queryFn: () => slaApi.listPolicies({ limit: 100, ...(selectedSiteId ? { site_id: selectedSiteId } : {}) }),
  });

  const breachesQuery = useQuery({
    queryKey: ['sla-breaches', { siteId: selectedSiteId }],
    queryFn: () => slaApi.listBreaches({ limit: 100, ...(selectedSiteId ? { site_id: selectedSiteId } : {}) }),
  });

  const createPolicyMutation = useMutation({
    mutationFn: (data: Partial<SLAPolicy>) => slaApi.createPolicy(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['sla-policies'] });
      queryClient.invalidateQueries({ queryKey: ['sla-summary'] });
      setShowCreateDialog(false);
    },
    // Errors propagate to FormDialog's banner via mutateAsync rejection.
  });

  const updatePolicyMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<SLAPolicy> }) => slaApi.updatePolicy(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['sla-policies'] });
      queryClient.invalidateQueries({ queryKey: ['sla-summary'] });
      setEditPolicy(null);
    },
    // Errors propagate to FormDialog's banner via mutateAsync rejection.
  });

  // The server deletes the breaches of a policy with it.
  const policiesDeleted = () => {
    queryClient.invalidateQueries({ queryKey: ['sla-policies'] });
    queryClient.invalidateQueries({ queryKey: ['sla-summary'] });
    queryClient.invalidateQueries({ queryKey: ['sla-breaches'] });
  };
  const deletePolicyMutation = useMutation({
    mutationFn: (policyId: string) => slaApi.deletePolicy(policyId),
    onSuccess: () => policiesDeleted(),
    onError: (err: any) => {
      toast({ title: t('SLAPage.toast.errorTitle'), description: getApiErrorMessage(err, t('SLAPage.toast.operationFailed')), variant: 'destructive' });
    },
  });

  // Bulk-delete: confirm, then run per-row deletes and report a single summary
  // toast; what stayed is named, with the reason.
  const handleBulkDeletePolicies = async () => {
    if (selectedPolicies.length === 0) return;
    const confirmed = await confirm({
      title: t('SLAPage.confirm.deleteMany.title'),
      description: t('SLAPage.confirm.deleteMany.description'),
      count: selectedPolicies.length,
      items: selectedPolicies.map((p) => p.name),
      confirmLabel: t('SLAPage.confirm.deleteMany.confirmLabel'),
      destructive: true,
    });
    if (!confirmed) return;
    const results = await Promise.allSettled(
      selectedPolicies.map((p) => slaApi.deletePolicy(p.id)),
    );
    const failed = results.filter((r) => r.status === 'rejected').length;
    policiesDeleted();
    setSelectedPolicies([]);
    toast(failed > 0
      ? {
          title: t('common:BulkRun.failed', { failed, total: results.length }),
          description: failureText(selectedPolicies, results, (p) => p.name),
          variant: 'destructive',
        }
      : { title: t('SLAPage.toast.policiesDeleted', { count: results.length }) });
  };

  const handleDeletePolicy = async (policy: SLAPolicy) => {
    const ok = await confirm({
      title: t('SLAPage.confirm.deleteOne.title', { name: policy.name }),
      description: t('SLAPage.confirm.deleteOne.description'),
      items: [policy.name],
      confirmLabel: t('SLAPage.confirm.deleteOne.confirmLabel'),
      destructive: true,
    });
    if (!ok) return;
    deletePolicyMutation.mutate(policy.id, {
      onSuccess: () => setSelectedPolicy(null),
    });
  };

  const bulkRun = useBulkRun();
  const acknowledgeBreachMutation = useMutation({
    mutationFn: (breachId: string) => slaApi.acknowledgeBreach(breachId),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['sla-breaches'] }),
    onError: (err: any) => {
      toast({ title: t('SLAPage.toast.errorTitle'), description: getApiErrorMessage(err, t('SLAPage.toast.operationFailed')), variant: 'destructive' });
    },
  });

  const evaluateMutation = useMutation({
    mutationFn: () => slaApi.evaluate(),
    onSuccess: (res: any) => {
      queryClient.invalidateQueries({ queryKey: ['sla-summary'] });
      queryClient.invalidateQueries({ queryKey: ['sla-policies'] });
      queryClient.invalidateQueries({ queryKey: ['sla-breaches'] });
      const r = res?.data ?? {};
      const evaluated = r.policies_evaluated ?? 0;
      const created = r.breaches_created ?? 0;
      const resolved = r.breaches_resolved ?? 0;
      toast({
        title: t('SLAPage.toast.evaluatedTitle'),
        description: t('SLAPage.toast.evaluated', { evaluated, created, resolved }),
      });
    },
    onError: (err: any) => {
      toast({ title: t('SLAPage.toast.errorTitle'), description: getApiErrorMessage(err, t('SLAPage.toast.operationFailed')), variant: 'destructive' });
    },
  });

  // SLA Policy form schema. Threshold strings stay as strings so we can
  // distinguish "unset" (empty) from "0".
  const slaPolicySchema = z.object({
    name: z.string().trim().min(1, t('SLAPage.form.nameRequired')),
    scope: z.string(),
    scope_id: z.string(),
    scope_name: z.string(),
    window: z.coerce.number().int().min(1).max(MAX_EVAL_MINUTES),
    health_min: z.string(),
    uptime_min: z.string(),
  }).superRefine((data, ctx) => {
    if (data.scope !== 'organization' && !data.scope_id) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['scope_id'], message: t('SLAPage.form.targetRequired') });
    }
    const measured = MEASURED[data.scope];
    if (measured && !data[measured.field]) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: [measured.field], message: t('SLAPage.form.thresholdRequired') });
    }
  });
  type SLAPolicyFormValues = z.infer<typeof slaPolicySchema>;
  const slaPolicyDefaults: SLAPolicyFormValues = {
    name: '',
    scope: 'site',
    scope_id: '',
    scope_name: '',
    window: 15,
    health_min: '80',
    uptime_min: '',
  };

  // Edit-thresholds form: name + eval window + the threshold the policy's scope measures. An older policy may carry
  // thresholds nothing measures: it can be renamed as it is, and drops them once a measured one is saved.
  const editMeasured = editPolicy ? MEASURED[editPolicy.scope] : undefined;
  const editUnmeasured = Object.entries(editPolicy?.thresholds ?? {})
    .filter(([key, value]) => value != null && key !== editMeasured?.key)
    .map(([key]) => metricLabel(key));
  const slaThresholdsSchema = z.object({
    name: z.string().trim().min(1, t('SLAPage.form.nameRequired')),
    window: z.coerce.number().int().min(1).max(MAX_EVAL_MINUTES),
    health_min: z.string(),
    uptime_min: z.string(),
  }).superRefine((data, ctx) => {
    if (editMeasured && editPolicy?.thresholds?.[editMeasured.key] != null && !data[editMeasured.field]) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: [editMeasured.field], message: t('SLAPage.form.thresholdRequired') });
    }
  });
  type SLAThresholdsFormValues = z.infer<typeof slaThresholdsSchema>;
  const editThresholdsDefaults: SLAThresholdsFormValues = editPolicy
    ? {
        name: editPolicy.name,
        window: editPolicy.evaluation_window_minutes,
        health_min: editPolicy.thresholds?.health_score_min != null ? String(editPolicy.thresholds.health_score_min) : '',
        uptime_min: editPolicy.thresholds?.uptime_percent_min != null ? String(editPolicy.thresholds.uptime_percent_min) : '',
      }
    : { name: '', window: 15, health_min: '', uptime_min: '' };

  const summary = summaryQuery.data?.data;
  const allPolicies = useMemo(() => policiesQuery.data?.data?.policies || [], [policiesQuery.data]);
  const activePolicies = allPolicies.filter((p) => p.status === 'active');
  const allBreaches = useMemo(() => breachesQuery.data?.data?.breaches || [], [breachesQuery.data]);

  const policies = useMemo(() => {
    if (!policySearch) return allPolicies;
    const q = policySearch.toLowerCase();
    return allPolicies.filter(
      (p) => p.name.toLowerCase().includes(q) || (p.scope_name || '').toLowerCase().includes(q),
    );
  }, [allPolicies, policySearch]);

  const breaches = useMemo(() => {
    let list = allBreaches;
    if (breachStatus !== 'all') list = list.filter((b) => b.status === breachStatus);
    if (breachSearch) {
      const q = breachSearch.toLowerCase();
      list = list.filter((b) => b.violated_metric.toLowerCase().includes(q)
        || metricLabel(b.violated_metric).toLowerCase().includes(q));
    }
    return list;
  }, [allBreaches, breachSearch, breachStatus, metricLabel]);

  // A later refresh failed: what the page shows is the last answer.
  const stale = [summaryQuery, policiesQuery, breachesQuery].filter((q) => q.isError && q.data !== undefined);
  const hasQueryError = summaryQuery.isError || policiesQuery.isError || breachesQuery.isError;

  const policyColumns: DataTableColumn<SLAPolicy>[] = [
    { id: 'name', header: t('SLAPage.columns.name'), accessorKey: 'name' },
    {
      id: 'status',
      header: t('SLAPage.columns.status'),
      accessorKey: 'status',
      cell: (row) => (
        <div className="flex flex-wrap items-center gap-1">
          <StatusBadge variant={row.status === 'active' ? 'success' : 'neutral'}>
            {policyStatusLabel(row.status)}
          </StatusBadge>
          <LostAuthorBadge show={row.author_lost_access} />
        </div>
      ),
    },
    {
      id: 'scope',
      header: t('SLAPage.columns.scope'),
      accessorKey: 'scope',
      cell: (row) => <TypeBadge type={row.scope}>{scopeLabel(row.scope)}</TypeBadge>,
    },
    { id: 'scope_name', header: t('SLAPage.columns.target'), accessorKey: 'scope_name', cell: (row) => row.scope_name || '-' },
    {
      id: 'compliance',
      header: t('SLAPage.columns.compliance'),
      accessorKey: 'current_compliance_percent',
      cell: (row) => <ComplianceGauge value={row.current_compliance_percent} unavailable={t('SLAPage.stats.notAvailable')} />,
    },
    {
      id: 'last_evaluated',
      header: t('SLAPage.columns.lastEvaluated'),
      accessorKey: 'last_evaluated_at',
      cell: (row) => row.last_evaluated_at
        ? formatDateTime(new Date(row.last_evaluated_at))
        : t('SLAPage.columns.never'),
    },
    {
      id: 'actions',
      header: '',
      sortable: false,
      cell: (row) => (
        <Button aria-label={t('common:viewNamed', { name: row.name })} variant="ghost" size="sm" onClick={() => setSelectedPolicy(row)}>
          <Eye className="h-4 w-4" />
        </Button>
      ),
    },
  ];

  // A breach carries only its policy's id. With a site chosen, that site's list leaves camera and recorder policies out.
  const policyName = (id: string) =>
    allPolicies.find((p) => p.id === id)?.name ?? (policiesQuery.data ? t('SLAPage.breaches.policyNotListed') : '-');

  const openBreaches = selectedBreaches.filter((b) => b.status === 'active');

  // Acknowledging follows the policy of the breach. One the list does not carry is left to the server.
  const mayAcknowledge = (breach: SLABreach) => {
    const policy = allPolicies.find((p) => p.id === breach.policy_id);
    return policy ? mayChange(policy) : mayWrite;
  };

  const breachName = (b: SLABreach) => `${policyName(b.policy_id)} (${metricLabel(b.violated_metric)})`;

  // The three figures stand closer: at 1440 the pinned button column covered the end of the start time.
  const figure = { className: 'px-2 text-sm', headerClassName: 'px-2' };
  const breachColumns: DataTableColumn<SLABreach>[] = [
    {
      id: 'severity',
      header: t('SLAPage.columns.severity'),
      accessorFn: (row) => severityRank(row.severity),
      cell: (row) => (
        <StatusBadge variant={SEVERITY_VARIANT[row.severity] || 'severity_info'}>{statusText(t, row.severity)}</StatusBadge>
      ),
    },
    { id: 'policy', className: 'text-sm', header: t('SLAPage.columns.policy'), accessorFn: (row) => policyName(row.policy_id), cell: (row) => policyName(row.policy_id) },
    {
      id: 'violated_metric', className: 'text-sm', header: t('SLAPage.columns.metric'), accessorKey: 'violated_metric',
      cell: (b) => <span title={b.violated_metric}>{metricLabel(b.violated_metric)}</span>,
    },
    {
      id: 'threshold', ...figure,
      header: t('SLAPage.columns.threshold'),
      accessorKey: 'threshold_value',
      cell: (row) => <span className="font-mono">{formatDecimal(row.threshold_value, 2)}</span>,
    },
    {
      id: 'actual', ...figure,
      header: t('SLAPage.columns.actual'),
      accessorKey: 'actual_value',
      cell: (row) => (
        <span className="font-mono text-destructive">
          {formatDecimal(row.actual_value, 2)}
        </span>
      ),
    },
    {
      id: 'deviation', ...figure,
      header: t('SLAPage.columns.deviation'),
      accessorKey: 'deviation_percent',
      cell: (row) => <span className="font-mono">{formatPercent(row.deviation_percent, 1)}</span>,
    },
    {
      id: 'status',
      header: t('SLAPage.columns.status'),
      accessorKey: 'status',
      cell: (row) => (
        <StatusBadge variant={BREACH_STATUS_VARIANT[row.status] || 'neutral'}>
          {breachStatusLabel(row.status)}
        </StatusBadge>
      ),
    },
    {
      id: 'started_at',
      header: t('SLAPage.columns.started'),
      accessorKey: 'started_at',
      cell: (row) => <DateTimeText value={new Date(row.started_at)} className="text-sm" />,
    },
    {
      id: 'actions',
      header: '',
      sortable: false,
      cell: (row) =>
        row.status === 'active' ? (
          <Button disabled={!mayAcknowledge(row) || acknowledgeBreachMutation.isPending}
            aria-label={t('SLAPage.actions.acknowledgeNamed', { name: breachName(row) })}
            variant="ghost"
            size="sm"
            onClick={() => acknowledgeBreachMutation.mutate(row.id)}
          >
            {t('SLAPage.actions.acknowledge')}
          </Button>
        ) : null,
    },
  ];

  if (hasQueryError && !summary && allPolicies.length === 0) {
    return (
      <div className="space-y-6">
        <PageHeader
          icon={Shield}
          title={t('SLAPage.header.title')}
          description={t('SLAPage.header.description')}
        />
        <ErrorState
          error={summaryQuery.error ?? policiesQuery.error}
          message={t('SLAPage.errorState.message')}
          onRetry={() => { summaryQuery.refetch(); policiesQuery.refetch(); breachesQuery.refetch(); }}
        />
      </div>
    );
  }

  const policySearchActive = policySearch !== '';
  const breachFiltersActive = breachSearch !== '' || breachStatus !== 'all';

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Shield}
        title={t('SLAPage.header.title')}
        description={t('SLAPage.header.description')}
        onRefresh={() => { summaryQuery.refetch(); policiesQuery.refetch(); breachesQuery.refetch(); }}
        refreshing={summaryQuery.isFetching || policiesQuery.isFetching}
        secondaryActions={[
          {
            label: t('SLAPage.actions.evaluateNow'),
            icon: RefreshCw,
            onClick: () => evaluateMutation.mutate(),
            loading: evaluateMutation.isPending,
            disabled: !mayWrite,
          },
        ]}
        primaryAction={{ label: t('SLAPage.actions.newPolicy'), icon: Plus, onClick: () => setShowCreateDialog(true), disabled: !mayWrite }}
      />

      <StaleReadBanner
        show={stale.length > 0}
        updatedAt={Math.min(...stale.map((q) => q.dataUpdatedAt))}
        onRetry={() => stale.forEach((q) => void q.refetch())}
      />

      <ViewOnlyNote show={!mayWrite && activeTab !== 'reports'} />

      <p className="text-sm text-muted-foreground" role="status">
        {t('SLAPage.measurementScope')}
      </p>

      <StatsGrid
        columns={4}
        isLoading={summaryQuery.isLoading}
        unavailable={summaryQuery.isError && !summary}
        stats={[
          { title: t('SLAPage.stats.activePolicies.title'), value: summary?.active_policies ?? 0, icon: Shield, variant: 'default', description: t('SLAPage.stats.activePolicies.description') },
          { title: t('SLAPage.stats.activeBreaches.title'), value: summary?.active_breaches ?? 0, icon: AlertTriangle, variant: 'destructive', description: t('SLAPage.stats.activeBreaches.description') },
          { title: t('SLAPage.stats.avgCompliance.title'), value: formatCompliance(summary?.avg_compliance_percent, t('SLAPage.stats.notAvailable')), icon: Gauge, variant: complianceVariant(summary?.avg_compliance_percent), description: t('SLAPage.stats.avgCompliance.description') },
          { title: t('SLAPage.stats.breaches24h.title'), value: summary?.breaches_last_24h ?? 0, icon: XCircle, variant: 'default', description: t('SLAPage.stats.breaches24h.description') },
        ]}
      />

      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="overview">{t('SLAPage.tabs.overview')}</TabsTrigger>
          <TabsTrigger value="policies">{t('SLAPage.tabs.policiesLabel')}{policiesQuery.data && <TabCount>{allPolicies.length}</TabCount>}</TabsTrigger>
          <TabsTrigger value="breaches">{t('SLAPage.tabs.breaches')}{breachesQuery.data && <TabCount>{allBreaches.length}</TabCount>}</TabsTrigger>
          <TabsTrigger value="reports">{t('SLAPage.tabs.reports')}</TabsTrigger>
        </TabsList>

        <TabsContent value="reports"><SLAReportsPanel policies={allPolicies} /></TabsContent>
        <TabsContent value="overview" className="space-y-4">
          {summaryQuery.isLoading && (
            <div className="space-y-4">
              <Skeleton className="h-24 rounded-xl" />
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {Array.from({ length: 6 }).map((_, i) => (
                  <Skeleton key={i} className="h-32 rounded-xl" />
                ))}
              </div>
            </div>
          )}
          {policiesQuery.isError && !policiesQuery.data && (
            <ErrorState variant="card" error={policiesQuery.error} message={t('SLAPage.policies.failed')} onRetry={() => void policiesQuery.refetch()} />
          )}
          {/* The server names the lowest one, also when every policy meets its targets (100%). */}
          {summary?.worst_policy?.current_compliance_percent != null && summary.worst_policy.current_compliance_percent < 100 && (
            <Card className="border-destructive/30">
              <CardHeader>
                <CardTitle className="text-sm text-destructive flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4" /> {t('SLAPage.overview.worstPerforming')}
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="flex items-center justify-between">
                  <div>
                    <p className="font-medium">{summary.worst_policy.name}</p>
                    <p className="text-sm text-muted-foreground">{scopeLine(summary.worst_policy)}</p>
                    <LostAuthorBadge show={summary.worst_policy.author_lost_access} />
                  </div>
                  <ComplianceGauge value={summary.worst_policy.current_compliance_percent} unavailable={t('SLAPage.stats.notAvailable')} />
                </div>
              </CardContent>
            </Card>
          )}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {activePolicies.slice(0, 6).map(policy => (
              <Card key={policy.id} className={cn('cursor-pointer hover:border-primary/50 transition-colors', PRESSABLE_FOCUS)} onClick={() => setSelectedPolicy(policy)} {...pressable(() => setSelectedPolicy(policy), { role: 'group', label: policy.name })}>
                <CardContent noOffset>
                  <div className="flex justify-between items-start mb-2">
                    <div>
                      <p className="font-medium">{policy.name}</p>
                      <p className="text-xs text-muted-foreground">{scopeLine(policy)}</p>
                      <LostAuthorBadge show={policy.author_lost_access} />
                    </div>
                    <StatusBadge variant={policy.status === 'active' ? 'success' : 'neutral'}>{policyStatusLabel(policy.status)}</StatusBadge>
                  </div>
                  <ComplianceGauge value={policy.current_compliance_percent} unavailable={t('SLAPage.stats.notAvailable')} />
                </CardContent>
              </Card>
            ))}
          </div>
          {activePolicies.length > 6 && (
            <Button variant="link" size="sm" onClick={() => setActiveTab('policies')}>{t('common:ConfirmDialog.moreItems', { count: activePolicies.length - 6 })}</Button>
          )}
        </TabsContent>

        <TabsContent value="policies" className="space-y-4">
          <PageToolbar>
            <SearchBar
              value={policySearch}
              resultCount={policies.length}
              onChange={setPolicySearch}
              placeholder={t('SLAPage.policies.searchPlaceholder')}
              className="w-full sm:w-auto"
            />
            {policySearchActive && (
              <Button variant="ghost" size="sm" onClick={() => setPolicySearch('')}>
                {t('SLAPage.actions.clearFilters')}
              </Button>
            )}
          </PageToolbar>
          <ListCapNote shown={allPolicies.length} total={policiesQuery.data?.data?.total} />
          {policiesQuery.isError && !policiesQuery.data ? (
            <ErrorState variant="card" error={policiesQuery.error} message={t('SLAPage.policies.failed')} onRetry={() => void policiesQuery.refetch()} />
          ) : (
            <DataTable
              columns={policyColumns}
              data={policies} searchQuery={policySearch}
              isLoading={policiesQuery.isLoading}
              selectable={mayWrite}
              onSelectionChange={setSelectedPolicies}
              selectedRows={selectedPolicies}
              getRowLabel={(r) => r.name}
              searchable={false}
              getRowId={(r) => r.id}
              itemName={t('SLAPage.itemNames.policies')}
            />
          )}
          <BulkActionsBar
            selectedCount={selectedPolicies.length}
            itemName={t('SLAPage.itemNames.policy')}
            onClear={() => setSelectedPolicies([])}
            actions={[
              {
                label: t('SLAPage.actions.editThresholds'),
                icon: Settings,
                // Threshold edits are per-policy; only enabled for a single selection.
                disabled: selectedPolicies.length !== 1 || !mayChange(selectedPolicies[0]),
                onClick: () => { if (selectedPolicies.length === 1) setEditPolicy(selectedPolicies[0]); },
              },
              {
                label: t('SLAPage.actions.delete'),
                icon: Trash2,
                disabled: !selectedPolicies.every(mayChange),
                variant: 'destructive',
                onClick: handleBulkDeletePolicies,
              },
            ]}
          />
        </TabsContent>

        <TabsContent value="breaches" className="space-y-4">
          <PageToolbar>
            <SearchBar
              value={breachSearch}
              resultCount={breaches.length}
              onChange={setBreachSearch}
              placeholder={t('SLAPage.breaches.searchPlaceholder')}
              className="w-full sm:w-auto"
            />
            <Select value={breachStatus} onValueChange={setBreachStatus}>
              <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-full sm:w-auto sm:min-w-[200px] sm:max-w-[280px]"><SelectValue placeholder={t('SLAPage.breaches.allStatuses')} /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('SLAPage.breaches.allStatuses')}</SelectItem>
                <SelectItem value="active">{t('SLAPage.breaches.statusActive')}</SelectItem>
                <SelectItem value="acknowledged">{t('SLAPage.breaches.statusAcknowledged')}</SelectItem>
                <SelectItem value="resolved">{t('SLAPage.breaches.statusResolved')}</SelectItem>
              </SelectContent>
            </Select>
            {breachFiltersActive && (
              <Button variant="ghost" size="sm" onClick={() => { setBreachSearch(''); setBreachStatus('all'); }}>
                {t('SLAPage.actions.clearFilters')}
              </Button>
            )}
          </PageToolbar>
          <ListCapNote shown={allBreaches.length} total={breachesQuery.data?.data?.total} />
          {breachesQuery.isError && !breachesQuery.data ? (
            <ErrorState variant="card" error={breachesQuery.error} message={t('SLAPage.breaches.failed')} onRetry={() => void breachesQuery.refetch()} />
          ) : (
            <DataTable
              columns={breachColumns}
              data={breaches} searchQuery={breachSearch}
              isLoading={breachesQuery.isLoading}
              selectable={mayWrite}
              onSelectionChange={setSelectedBreaches}
              selectedRows={selectedBreaches}
              getRowLabel={breachName}
              searchable={false}
              getRowId={(r) => r.id}
              itemName={t('SLAPage.itemNames.breaches')}
            />
          )}
          <BulkActionsBar
            selectedCount={selectedBreaches.length}
            itemName={t('SLAPage.itemNames.breach')}
            onClear={() => setSelectedBreaches([])}
            actions={[
              {
                label: t('SLAPage.actions.acknowledge'),
                icon: Check,
                // The server writes who and when over an earlier acknowledgement: only the open ones are sent.
                disabled: !openBreaches.length || !openBreaches.every(mayAcknowledge),
                onClick: () => {
                  void bulkRun(openBreaches, breachName, (b) => slaApi.acknowledgeBreach(b.id),
                    () => queryClient.invalidateQueries({ queryKey: ['sla-breaches'] }));
                  setSelectedBreaches([]);
                },
              },
            ]}
          />
        </TabsContent>
      </Tabs>

      {/* Policy Detail Dialog */}
      <Dialog open={!!selectedPolicy} onOpenChange={(open) => !open && setSelectedPolicy(null)}>
        <DialogContent className="max-w-lg">
          <DialogHeader><DialogTitle>{selectedPolicy?.name}</DialogTitle></DialogHeader>
          {selectedPolicy && (
            <div className="space-y-4 text-sm">
              <ComplianceGauge value={selectedPolicy.current_compliance_percent} unavailable={t('SLAPage.stats.notAvailable')} />
              <div className="grid grid-cols-2 gap-3">
                <div><span className="text-muted-foreground">{t('SLAPage.detail.scope')}</span> {scopeLabel(selectedPolicy.scope)}</div>
                <div><span className="text-muted-foreground">{t('SLAPage.detail.target')}</span> {selectedPolicy.scope_name || '-'}</div>
                <div><span className="text-muted-foreground">{t('SLAPage.detail.evalWindow')}</span> {t('SLAPage.detail.minutes', { count: selectedPolicy.evaluation_window_minutes })}</div>
                <div><span className="text-muted-foreground">{t('SLAPage.detail.consecutive')}</span> {selectedPolicy.breach_after_consecutive}</div>
              </div>
              <div>
                <Label className="mb-2 block">{t('SLAPage.detail.thresholds')}</Label>
                <div className="bg-muted rounded-md p-3 space-y-1">
                  {Object.entries(selectedPolicy.thresholds || {}).map(([key, val]) => (
                    <div key={key} className="flex justify-between">
                      <span className="text-muted-foreground">{metricLabel(key)}</span>
                      <span className="font-mono">{String(val)}</span>
                    </div>
                  ))}
                </div>
              </div>
              {selectedPolicy.last_evaluated_at && (
                <p className="text-xs text-muted-foreground">
                  {t('SLAPage.detail.lastEvaluated', { date: formatDateTime(new Date(selectedPolicy.last_evaluated_at)) })}
                </p>
              )}
            </div>
          )}
          {selectedPolicy && (
            <DialogFooter>
              <Button
                variant="destructive"
                onClick={() => handleDeletePolicy(selectedPolicy)}
                disabled={!mayChange(selectedPolicy) || deletePolicyMutation.isPending}
              >
                <Trash2 className="h-4 w-4 mr-2" />
                {t('SLAPage.actions.delete')}
              </Button>
              <Button
                disabled={!mayChange(selectedPolicy)}
                onClick={() => { setEditPolicy(selectedPolicy); setSelectedPolicy(null); }}
              >
                <Settings className="h-4 w-4 mr-2" />
                {t('SLAPage.actions.editThresholds')}
              </Button>
            </DialogFooter>
          )}
        </DialogContent>
      </Dialog>

      {/* Create Policy Dialog */}
      <FormDialog<SLAPolicyFormValues>
        open={showCreateDialog}
        onOpenChange={setShowCreateDialog}
        title={t('SLAPage.dialog.newPolicyTitle')}
        schema={slaPolicySchema}
        defaultValues={slaPolicyDefaults}
        submitLabel={t('SLAPage.dialog.createPolicy')}
        onSubmit={async (values) => {
          const measured = MEASURED[values.scope];
          const whole = values.scope === 'organization';
          await createPolicyMutation.mutateAsync({
            name: values.name,
            scope: values.scope,
            scope_id: whole ? undefined : values.scope_id,
            scope_name: whole ? undefined : values.scope_name || undefined,
            thresholds: { [measured.key]: Number(values[measured.field]) },
            evaluation_window_minutes: values.window,
          } as any);
        }}
      >
        {(form) => {
          const scope = form.watch('scope');
          const measured = MEASURED[scope];
          return (
            <>
              <FormField
                control={form.control}
                name="name"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('SLAPage.form.name')}</FormLabel>
                    <FormControl>
                      <Input placeholder={t('SLAPage.form.namePlaceholder')} {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <div className="grid grid-cols-2 gap-4">
                <FormField
                  control={form.control}
                  name="scope"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>{t('SLAPage.form.scope')}</FormLabel>
                      <Select
                        value={field.value}
                        onValueChange={(value) => {
                          field.onChange(value);
                          // A target belongs to its scope: a site's id is no camera.
                          form.setValue('scope_id', '');
                          form.setValue('scope_name', '');
                          form.clearErrors('scope_id');
                        }}
                      >
                        <FormControl>
                          <SelectTrigger><SelectValue /></SelectTrigger>
                        </FormControl>
                        <SelectContent>
                          {policyScopes.map((value) => (
                            <SelectItem key={value} value={value}>{scopeLabel(value)}</SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                      <FormMessage />
                    </FormItem>
                  )}
                />
                <FormField
                  control={form.control}
                  name="window"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>{t('SLAPage.form.evalWindow')}</FormLabel>
                      <FormControl>
                        <Input type="number" min={1} max={MAX_EVAL_MINUTES} {...field} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />
              </div>
              {(scope === 'site' || scope === 'camera' || scope === 'nvr') && (
                <FormField
                  control={form.control}
                  name="scope_id"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>{scopeLabel(scope)}</FormLabel>
                      <FormControl>
                        <ScopeTargetSelect
                          key={scope}
                          kind={scope}
                          value={field.value}
                          onChange={(id, name) => {
                            field.onChange(id);
                            form.setValue('scope_name', name);
                            form.clearErrors('scope_id');
                          }}
                          label={scopeLabel(scope)}
                        />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />
              )}
              <div>
                <Label className="mb-2 block">{t('SLAPage.detail.thresholds')}</Label>
                <div className="space-y-2">
                  <FormField
                    key={measured.field}
                    control={form.control}
                    name={measured.field}
                    render={({ field }) => (
                      <FormItem>
                        <div className="flex items-center gap-2">
                          <FormLabel className="w-40 text-xs">{t(measured.label)}</FormLabel>
                          <FormControl>
                            <Input type="number" min={0} max={100} step="any" className="flex-1" {...field} />
                          </FormControl>
                        </div>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                  <p className="text-xs text-muted-foreground">{t(measured.hint)}</p>
                </div>
              </div>
            </>
          );
        }}
      </FormDialog>

      {/* Edit Thresholds Dialog */}
      <FormDialog<SLAThresholdsFormValues>
        open={!!editPolicy}
        onOpenChange={(open) => !open && setEditPolicy(null)}
        title={t('SLAPage.actions.editThresholds')}
        schema={slaThresholdsSchema}
        defaultValues={editThresholdsDefaults}
        onSubmit={async (values) => {
          if (!editPolicy) return;
          const minimum = editMeasured ? values[editMeasured.field] : '';
          await updatePolicyMutation.mutateAsync({
            id: editPolicy.id,
            data: {
              name: values.name,
              ...(editMeasured && minimum ? { thresholds: { [editMeasured.key]: Number(minimum) } } : {}),
              evaluation_window_minutes: values.window,
            } as Partial<SLAPolicy>,
          });
        }}
      >
        {(form) => (
          <>
            <FormField
              control={form.control}
              name="name"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('SLAPage.form.name')}</FormLabel>
                  <FormControl>
                    <Input placeholder={t('SLAPage.form.namePlaceholder')} {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <FormField
              control={form.control}
              name="window"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('SLAPage.form.evalWindow')}</FormLabel>
                  <FormControl>
                    <Input type="number" min={1} max={MAX_EVAL_MINUTES} {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <div>
              <Label className="mb-2 block">{t('SLAPage.detail.thresholds')}</Label>
              <div className="space-y-2">
                {editMeasured && (
                  <FormField
                    key={editMeasured.field}
                    control={form.control}
                    name={editMeasured.field}
                    render={({ field }) => (
                      <FormItem>
                        <div className="flex items-center gap-2">
                          <FormLabel className="w-40 text-xs">{t(editMeasured.label)}</FormLabel>
                          <FormControl>
                            <Input type="number" min={0} max={100} step="any" className="flex-1" {...field} />
                          </FormControl>
                        </div>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                )}
                {editPolicy && (!editMeasured || editUnmeasured.length > 0) && (
                  <p className="text-xs text-muted-foreground">
                    {editMeasured
                      ? t('SLAPage.form.thresholdsNotMeasured', { metrics: editUnmeasured.join(', ') })
                      : t('SLAPage.form.scopeNotMeasured', { scope: scopeLabel(editPolicy.scope).toLowerCase() })}
                  </p>
                )}
              </div>
            </div>
          </>
        )}
      </FormDialog>
    </div>
  );
}
