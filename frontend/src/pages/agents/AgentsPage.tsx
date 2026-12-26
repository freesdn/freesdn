// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Remote Agents Page
 *
 * Canonical list-page pattern.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { statusText } from '@/lib/statusText';
import { Link } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { z } from 'zod';
import { useSiteStore } from '@/stores/siteStore';
import {
  Server,
  Plus,
  Wifi,
  WifiOff,
  Trash2,
  AlertTriangle,
  CheckCircle,
  ShieldCheck,
  ShieldOff,
  Download,
  MoreHorizontal,
  Play,
} from 'lucide-react';
import { useMayWrite, useMayWriteAt, useWritableSites, ViewOnlyNote } from '@/components/auth/writeAccess';
import { PageHeader, PageToolbar } from '@/components/layout';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { SearchBar } from '@/components/ui/search-bar';
import { StatsGrid } from '@/components/ui/stats-grid';
import { StatusBadge, type StatusVariant } from '@/components/ui/status-indicator';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { ErrorState, FailedRead, NoResultsState, type ReadState, StaleReadBanner } from '@/components/ui/empty-state';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { FormDialog } from '@/components/ui/form-dialog';
import { FormControl, FormField, FormItem, FormLabel, FormMessage } from '@/components/ui/form';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  agentsApi,
  sitePickerQuery,
  type AgentSummary,
  type Site,
} from '@/lib/api';
import { agentFleetApi } from '@/lib/api/agents';
import { FleetActivityPanel } from '@/components/agent/FleetActivityPanel';
import { AgentRegisterCommands } from '@/components/agent/AgentRegisterCommands';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { downloadCsv, escapeCell } from '@/lib/csv';
import { getApiErrorMessage } from '@/lib/api/errors';
import { formatLocale, formatDateTime } from '@/lib/formatLocale';
import { useRememberedState } from '@/hooks/useRememberedState';
import { localDate } from '@/lib/localInput';
import { wholeList } from '@/lib/api/readAllPages';

const AGENT_STATUS_VARIANT: Record<string, StatusVariant> = {
  online: 'connected',
  offline: 'disconnected',
  connecting: 'syncing',
  error: 'error',
  maintenance: 'updating',
};

// Maps agent_type → i18n key suffix under AgentsPage.agentTypes.*
// (module-level: translated at the render/use site, not here).
const agentTypeLabelKeys: Record<string, string> = {
  site: 'site',
  scanner: 'scanner',
  collector: 'collector',
  gateway: 'gateway',
};

// ─── Register Agent Dialog ─────────────────────────────────────────────

type TFunc = (key: string, options?: Record<string, unknown>) => string;

const buildRegisterSchema = (t: TFunc) =>
  z.object({
    site_id: z.string().min(1, t('AgentsPage.register.validation.siteRequired')),
    name: z.string().min(1, t('AgentsPage.register.validation.nameRequired')),
    agent_type: z.enum(['site', 'scanner', 'collector', 'gateway']),
    description: z.string(),
  });
type RegisterFormValues = z.infer<ReturnType<typeof buildRegisterSchema>>;

function RegisterAgentDialog({
  open,
  onOpenChange,
  sites,
  sitesRead,
  defaultSiteId,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  sites: Site[];
  sitesRead: ReadState;
  defaultSiteId?: string | null;
}) {
  const { t } = useTranslation('agents');
  const registerSchema = buildRegisterSchema(t);
  const [planned, setPlanned] = useState<RegisterFormValues | null>(null);

  const handleClose = () => {
    setPlanned(null);
    onOpenChange(false);
  };

  // The agent registers itself, so nothing is created here: an entry made on this page had an id and a key that no
  // agent can take. The form fills the command to run on the agent's machine.
  if (planned) {
    return (
      <Dialog open={open} onOpenChange={handleClose}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>{t('AgentsPage.register.title')}</DialogTitle>
            <DialogDescription>
              {t('AgentsPage.register.commandDescription')}
            </DialogDescription>
          </DialogHeader>
          <AgentRegisterCommands
            siteId={planned.site_id}
            name={planned.name}
            agentType={planned.agent_type}
            description={planned.description || undefined}
          />
          <DialogFooter>
            <Button onClick={handleClose}>{t('AgentsPage.register.done')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    );
  }

  return (
    <FormDialog<RegisterFormValues>
      open={open}
      onOpenChange={handleClose}
      title={t('AgentsPage.register.title')}
      description={t('AgentsPage.register.description')}
      schema={registerSchema}
      defaultValues={{
        site_id: defaultSiteId ?? '',
        name: '',
        agent_type: 'site',
        description: '',
      }}
      submitLabel={t('AgentsPage.register.submit')}
      contentClassName="max-w-2xl"
      onSubmit={setPlanned}
    >
      {(form) => (
        <>
          <FormField
            control={form.control}
            name="site_id"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('AgentsPage.register.fields.site')}</FormLabel>
                <Select value={field.value} onValueChange={field.onChange}>
                  <FormControl>
                    <SelectTrigger>
                      <SelectValue placeholder={t('AgentsPage.register.fields.sitePlaceholder')} />
                    </SelectTrigger>
                  </FormControl>
                  <SelectContent>
                    {sites.map((site) => (
                      <SelectItem key={site.id} value={site.id}>
                        {site.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <FailedRead read={sitesRead} />
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="name"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('AgentsPage.register.fields.name')}</FormLabel>
                <FormControl>
                  <Input placeholder={t('AgentsPage.register.fields.namePlaceholder')} {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="agent_type"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('AgentsPage.register.fields.agentType')}</FormLabel>
                <Select value={field.value} onValueChange={field.onChange}>
                  <FormControl>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                  </FormControl>
                  <SelectContent>
                    <SelectItem value="site">{t('AgentsPage.agentTypes.site')}</SelectItem>
                    <SelectItem value="scanner">{t('AgentsPage.agentTypes.scanner')}</SelectItem>
                    <SelectItem value="collector">{t('AgentsPage.agentTypes.collector')}</SelectItem>
                    <SelectItem value="gateway">{t('AgentsPage.agentTypes.gateway')}</SelectItem>
                  </SelectContent>
                </Select>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="description"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('AgentsPage.register.fields.descriptionLabel')}</FormLabel>
                <FormControl>
                  <Input placeholder={t('AgentsPage.register.fields.descriptionPlaceholder')} {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
        </>
      )}
    </FormDialog>
  );
}

// ─── Page ──────────────────────────────────────────────────────────────

export default function AgentsPage() {
  const { t } = useTranslation('agents');
  // The server's own rules (endpoints/agents.py): each action asks for its own permission.
  const mayCreate = useMayWrite('agent:create');
  const mayWrite = useMayWrite('agent:write');
  const mayApprove = useMayWrite('agent:admin');
  const mayDelete = useMayWrite('agent:delete');
  // A row goes by its own site.
  const mayWriteAt = useMayWriteAt();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const confirmAction = useConfirm();
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const [registerDialogOpen, setRegisterDialogOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useRememberedState<string>('statusFilter', 'all');
  const [typeFilter, setTypeFilter] = useRememberedState<string>('typeFilter', 'all');
  const [selectedAgents, setSelectedAgents] = useState<AgentSummary[]>([]);

  // Fetch agents
  const {
    data: agentsData,
    isLoading,
    error,
    isLoadingError,
    isRefetchError,
    dataUpdatedAt,
    refetch,
  } = useQuery({
    queryKey: ['agents', selectedSiteId, statusFilter, typeFilter],
    queryFn: async () => {
      const params: Record<string, any> = { per_page: 200 };
      if (selectedSiteId) params.site_id = selectedSiteId;
      if (statusFilter !== 'all') params.status = statusFilter;
      if (typeFilter !== 'all') params.agent_type = typeFilter;
      return (await wholeList<AgentSummary>(200, (_offset, page) => agentsApi.list({ ...params, page }))).data;
    },
    refetchInterval: 30000,
  });

  // Stats, org-wide. The /agents/stats endpoint is organization-scoped and
  // ignores site_id, so the query key must NOT include selectedSiteId
  // (keying on it would cache a per-site copy of identical org-wide numbers).
  const { data: stats, isLoading: statsLoading, isError: statsError } = useQuery({
    queryKey: ['agent-stats'],
    queryFn: async () => {
      const response = await agentsApi.stats();
      return response.data;
    },
    refetchInterval: 30000,
  });

  // Fleet activity overview (schedules, runs 24h, discoveries)
  const { data: fleet, isLoading: fleetLoading, isError: fleetError } = useQuery({
    queryKey: ['agent-fleet-overview'],
    queryFn: async () => {
      const response = await agentFleetApi.overview();
      return response.data;
    },
    refetchInterval: 30000,
  });

  // Sites for registration
  // The shared site-list query: one key, one fetch, one page size (the bare ['sites'] key was
  // fetched at 20 here and at 100 on the VPN page, so the first page to load decided for all).
  const sitesQuery = useQuery(sitePickerQuery);
  const sites = useWritableSites<Site>(sitesQuery.data?.items || []);

  // Mutations
  const approveMutation = useMutation({
    mutationFn: (agentId: string) => agentsApi.approve(agentId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['agents'] });
      queryClient.invalidateQueries({ queryKey: ['agent-stats'] });
    },
    onError: (err: any) => {
      toast({ title: t('AgentsPage.toasts.approveFailed.title'), description: getApiErrorMessage(err, t('AgentsPage.toasts.approveFailed.description')), variant: 'destructive' });
    },
  });

  const disconnectMutation = useMutation({
    mutationFn: (agentId: string) => agentsApi.disconnect(agentId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['agents'] });
      queryClient.invalidateQueries({ queryKey: ['agent-stats'] });
    },
    onError: (err: any) => {
      toast({ title: t('AgentsPage.toasts.disconnectFailed.title'), description: getApiErrorMessage(err, t('AgentsPage.toasts.disconnectFailed.description')), variant: 'destructive' });
    },
  });

  // The end of every action on one or more agents: what worked, what did not, and fresh rows and counts.
  const finishBulk = (kind: 'approve' | 'enable' | 'disable' | 'delete', results: PromiseSettledResult<unknown>[]) => {
    const ok = results.filter((r) => r.status === 'fulfilled').length;
    const fail = results.length - ok;
    toast({
      title: t(`AgentsPage.bulk.${kind}.${fail ? 'failedTitle' : 'toastTitle'}`),
      description: fail
        ? t(`AgentsPage.bulk.${kind}.resultWithFailures`, { ok, fail })
        : t(`AgentsPage.bulk.${kind}.result`, { ok }),
      variant: fail > 0 ? 'destructive' : undefined,
    });
    setSelectedAgents([]);
    queryClient.invalidateQueries({ queryKey: ['agents'] });
    queryClient.invalidateQueries({ queryKey: ['agent-stats'] });
  };

  const setEnabled = async (targets: AgentSummary[], enabled: boolean) => {
    if (!enabled) {
      const confirmed = await confirmAction({
        title: t('AgentsPage.bulk.disable.confirmTitle', { count: targets.length }),
        description: t('AgentsPage.bulk.disable.confirmBody'),
        items: targets.map((a) => a.name),
        confirmLabel: t('AgentsPage.bulk.disable.confirmAction', { count: targets.length }),
        destructive: true,
      });
      if (!confirmed) return;
    }
    const results = await Promise.allSettled(targets.map((a) => agentsApi.update(a.id, { is_enabled: enabled })));
    finishBulk(enabled ? 'enable' : 'disable', results);
  };

  const allAgents: AgentSummary[] = agentsData?.items || [];

  // Apply local search filter
  const agents = allAgents.filter((agent) => {
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      const matches =
        agent.name.toLowerCase().includes(q) ||
        (agent.last_ip ?? '').toLowerCase().includes(q) ||
        (agent.site_name ?? '').toLowerCase().includes(q);
      if (!matches) return false;
    }
    return true;
  });

  const hasActiveFilters = searchQuery !== '' || statusFilter !== 'all' || typeFilter !== 'all';
  const handleClearFilters = () => {
    setSearchQuery('');
    setStatusFilter('all');
    setTypeFilter('all');
  };

  // Client-side CSV export of the rows already loaded (respects the active
  // search/status/type filters). No backend round-trip.
  const handleExport = () => {
    const headers = ['id', 'name', 'agent_type', 'status', 'is_approved', 'site_name', 'last_ip', 'last_heartbeat'];
    // Route through the shared guarded escaper: it adds the spreadsheet
    // formula-injection neutralisation this local copy
    // lacked, and also quotes on a bare CR.
    const escape = (v: unknown) => escapeCell(v);
    const rows = agents.map((a) => [
      a.id,
      a.name,
      a.agent_type,
      a.status,
      a.is_approved,
      a.site_name ?? '',
      a.last_ip ?? '',
      a.last_heartbeat ?? '',
    ]);
    const csv = [headers, ...rows].map((r) => r.map(escape).join(',')).join('\n');
    downloadCsv(`agents-${localDate()}.csv`, csv);
  };

  // Columns
  const columns: DataTableColumn<AgentSummary>[] = [
    {
      id: 'name',
      header: t('AgentsPage.columns.agent'),
      accessorKey: 'name',
      cell: (agent) => {
        const isOnline = agent.status === 'online';
        return (
          <div className="flex items-center gap-3 min-w-0">
            <div
              className={`flex h-9 w-9 items-center justify-center rounded-lg flex-shrink-0 ${
                isOnline ? 'bg-success/10' : 'bg-muted'
              }`}
            >
              <Server className={`h-4 w-4 ${isOnline ? 'text-success' : 'text-muted-foreground'}`} />
            </div>
            <div className="min-w-0">
              <Link
                to={`/agents/${agent.id}`}
                className="font-medium truncate hover:underline"
              >
                {agent.name}
              </Link>
              <div className="text-xs text-muted-foreground font-mono truncate" title={agent.id}>
                {agent.id.slice(0, 8)}…
              </div>
            </div>
          </div>
        );
      },
    },
    {
      id: 'type',
      header: t('AgentsPage.columns.type'),
      accessorKey: 'agent_type',
      cell: (agent) => (
        <span className="text-sm">
          {agentTypeLabelKeys[agent.agent_type]
            ? t(`AgentsPage.agentTypes.${agentTypeLabelKeys[agent.agent_type]}`)
            : agent.agent_type}
        </span>
      ),
    },
    {
      id: 'status',
      header: t('AgentsPage.columns.status'),
      accessorKey: 'status',
      cell: (agent) => (
        <div className="flex flex-col items-start gap-1">
          <StatusBadge variant={AGENT_STATUS_VARIANT[agent.status] ?? 'unknown'}>
            {AGENT_STATUS_VARIANT[agent.status]
              ? t(`AgentsPage.status.${agent.status}`)
              : statusText(t, agent.status)}
          </StatusBadge>
          {!agent.is_approved && (
            <StatusBadge variant="warning" hideIcon size="sm">
              {t('AgentsPage.status.pendingApproval')}
            </StatusBadge>
          )}
          {agent.is_enabled === false && (
            <StatusBadge variant="disconnected" hideIcon size="sm">
              {t('AgentsPage.status.disabled')}
            </StatusBadge>
          )}
          {/* Online says only that it answers: a listener can be down, or its clock off. Its own page names it. */}
          {agent.needs_attention && (
            <span title={t('AgentsPage.status.needsAttentionHint')}>
              <StatusBadge variant="warning" size="sm">
                {t('AgentsPage.status.needsAttention')}
              </StatusBadge>
            </span>
          )}
        </div>
      ),
    },
    {
      id: 'site',
      header: t('AgentsPage.columns.site'),
      accessorFn: (a) => a.site_name ?? '',
      cell: (agent) => (
        <span className="text-sm text-muted-foreground">{agent.site_name || '-'}</span>
      ),
    },
    {
      id: 'ip',
      header: t('AgentsPage.columns.lastIp'),
      accessorFn: (a) => a.last_ip ?? '',
      cell: (agent) => (
        <span className="text-sm font-mono text-muted-foreground">{agent.last_ip || '-'}</span>
      ),
    },
    {
      id: 'heartbeat',
      header: t('AgentsPage.columns.lastHeartbeat'),
      accessorFn: (a) => a.last_heartbeat ?? '',
      cell: (agent) => (
        <span className="text-xs text-muted-foreground">
          {agent.last_heartbeat ? formatDateTime(new Date(agent.last_heartbeat)) : t('AgentsPage.never')}
        </span>
      ),
    },
    {
      id: 'actions',
      header: '',
      sortable: false,
      cell: (agent) => (
        <div className="flex justify-end" onClick={(e) => e.stopPropagation()}>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" size="icon" className="h-8 w-8" aria-label={t('AgentsPage.actions.menuLabel', { name: agent.name })}>
                <MoreHorizontal className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              {/* The page's note is about the account; here it is about the site of this one agent. */}
              {mayWrite && !mayWriteAt('agent:write', agent.site_id) && (
                <DropdownMenuLabel className="max-w-56 text-xs font-normal text-muted-foreground">{t('AgentsPage.viewOnlyAgent')}</DropdownMenuLabel>
              )}
              {!agent.is_approved && (
                <DropdownMenuItem disabled={!mayWriteAt('agent:admin', agent.site_id) || approveMutation.isPending} onClick={() => approveMutation.mutate(agent.id)}>
                  <ShieldCheck className="h-4 w-4 mr-2" />
                  {t('AgentsPage.actions.approveAgent')}
                </DropdownMenuItem>
              )}
              {agent.is_approved && agent.status === 'online' && (
                <DropdownMenuItem asChild>
                  <Link to={`/agents/${agent.id}`}>
                    <Play className="h-4 w-4 mr-2" />
                    {t('AgentsPage.actions.runScan')}
                  </Link>
                </DropdownMenuItem>
              )}
              {agent.is_enabled === false ? (
                <DropdownMenuItem disabled={!mayWriteAt('agent:write', agent.site_id)} onClick={() => void setEnabled([agent], true)}>
                  <ShieldCheck className="h-4 w-4 mr-2" />
                  {t('AgentsPage.actions.enableAgent')}
                </DropdownMenuItem>
              ) : (
                <DropdownMenuItem disabled={!mayWriteAt('agent:write', agent.site_id)} onClick={() => void setEnabled([agent], false)}>
                  <ShieldOff className="h-4 w-4 mr-2" />
                  {t('AgentsPage.actions.disableAgent')}
                </DropdownMenuItem>
              )}
              <DropdownMenuSeparator />
              <DropdownMenuItem
                disabled={!mayWriteAt('agent:delete', agent.site_id)}
                className="text-destructive focus:text-destructive"
                onClick={async () => {
                  const ok = await confirmAction({
                    title: t('AgentsPage.actions.disconnectTitle', { name: agent.name }),
                    description: t('AgentsPage.actions.disconnectBody'),
                    items: [agent.name],
                    confirmLabel: t('AgentsPage.actions.disconnectAction'),
                    destructive: true,
                  });
                  if (!ok) return;
                  disconnectMutation.mutate(agent.id);
                }}
              >
                <Trash2 className="h-4 w-4 mr-2" />
                {t('AgentsPage.actions.disconnectAction')}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      ),
    },
  ];

  if (isLoadingError) {
    return (
      <div className="space-y-6">
        <PageHeader
          title={t('AgentsPage.pageHeader.title')}
          description={t('AgentsPage.pageHeader.description')}
          icon={Server}
        />
        <ErrorState
          message={getApiErrorMessage(error, t('AgentsPage.errors.loadFailed'))}
          onRetry={() => refetch()}
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        title={t('AgentsPage.pageHeader.title')}
        description={t('AgentsPage.pageHeader.description')}
        icon={Server}
        onRefresh={() => refetch()}
        refreshing={isLoading}
        secondaryActions={[
          { label: t('AgentsPage.actions.export'), icon: Download, onClick: handleExport },
        ]}
        primaryAction={{
          label: t('AgentsPage.actions.registerAgent'),
          icon: Plus,
          onClick: () => setRegisterDialogOpen(true),
          disabled: !mayCreate,
        }}
      />
      <StaleReadBanner show={isRefetchError} updatedAt={dataUpdatedAt} onRetry={() => void refetch()} />

      <ViewOnlyNote show={!mayCreate && !mayWrite && !mayApprove && !mayDelete} />
      {(mayCreate || mayWrite) && !mayApprove && !mayDelete && <p className="text-sm text-muted-foreground">{t('AgentsPage.adminOnly')}</p>}

      {/* Stats, top row: agent connection state. These come from the
          org-scoped /agents/stats endpoint (site filter does not apply). */}
      <div className="text-xs font-medium text-muted-foreground">
        {t('common:SiteSelector.allSites')}
      </div>
      <StatsGrid
        columns={4}
        isLoading={statsLoading}
        unavailable={statsError && !stats}
        stats={[
          {
            title: t('AgentsPage.stats.totalAgents.title'),
            value: stats?.total ?? 0,
            icon: Server,
            variant: 'default',
            description: t('AgentsPage.stats.totalAgents.description'),
          },
          {
            title: t('AgentsPage.stats.online.title'),
            value: stats?.online ?? 0,
            icon: Wifi,
            variant: 'success',
            description: t('AgentsPage.stats.online.description'),
          },
          {
            title: t('AgentsPage.stats.offline.title'),
            value: stats?.offline ?? 0,
            icon: WifiOff,
            variant: (stats?.offline ?? 0) > 0 ? 'warning' : 'default',
            description: t('AgentsPage.stats.offline.description'),
          },
          {
            title: t('AgentsPage.stats.pendingApproval.title'),
            value: stats?.pending_approval ?? 0,
            icon: ShieldOff,
            variant: (stats?.pending_approval ?? 0) > 0 ? 'warning' : 'default',
            description: t('AgentsPage.stats.pendingApproval.description'),
          },
        ]}
      />

      {/* Stats, second row: fleet activity (schedules, runs, discoveries) */}
      <StatsGrid
        columns={4}
        isLoading={fleetLoading}
        unavailable={fleetError && !fleet}
        stats={[
          {
            title: t('AgentsPage.fleet.activeSchedules.title'),
            value: fleet?.schedules_enabled ?? 0,
            icon: Play,
            variant: 'default',
            description: t('AgentsPage.fleet.activeSchedules.description', { count: fleet?.schedules_total ?? 0 }),
          },
          {
            title: t('AgentsPage.fleet.runs24h.title'),
            value: fleet?.runs_24h ?? 0,
            icon: CheckCircle,
            variant: (fleet?.runs_24h_failed ?? 0) > 0 ? 'warning' : fleet?.runs_24h ? 'success' : 'default',
            description:
              (fleet?.runs_24h_failed ?? 0) > 0
                ? t('AgentsPage.fleet.runs24h.failed', { count: fleet?.runs_24h_failed })
                : fleet?.runs_24h
                  ? t('AgentsPage.fleet.runs24h.allSucceeded')
                  : t('AgentsPage.fleet.runs24h.none'),
          },
          {
            title: t('AgentsPage.fleet.discoveredHosts.title'),
            value: fleet?.discovered_hosts_total ?? 0,
            icon: Server,
            variant: 'default',
            description: t('AgentsPage.fleet.discoveredHosts.description', { count: fleet?.discovered_hosts_unadopted ?? 0 }),
          },
          {
            title: t('AgentsPage.fleet.lastRun.title'),
            value: fleet?.last_run_at
              ? new Date(fleet.last_run_at).toLocaleString(formatLocale(), {
                  month: 'short',
                  day: 'numeric',
                  hour: '2-digit',
                  minute: '2-digit',
                })
              : '-',
            icon: AlertTriangle,
            variant: 'default',
            description: fleet?.last_run_at ? t('AgentsPage.fleet.lastRun.mostRecent') : t('AgentsPage.fleet.lastRun.noRuns'),
          },
        ]}
      />

      {/* Toolbar */}
      <PageToolbar>
        <SearchBar
          value={searchQuery}
          resultCount={agents.length}
          onChange={setSearchQuery}
          placeholder={t('AgentsPage.toolbar.searchPlaceholder')}
          className="w-full sm:w-auto"
        />
        <Select value={statusFilter} onValueChange={setStatusFilter}>
          <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-full sm:w-auto sm:min-w-[160px] sm:max-w-[280px]">
            <SelectValue placeholder={t('AgentsPage.toolbar.allStatuses')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('AgentsPage.toolbar.allStatuses')}</SelectItem>
            <SelectItem value="online">{t('AgentsPage.status.online')}</SelectItem>
            <SelectItem value="offline">{t('AgentsPage.status.offline')}</SelectItem>
            <SelectItem value="connecting">{t('AgentsPage.status.connecting')}</SelectItem>
            <SelectItem value="error">{t('AgentsPage.status.error')}</SelectItem>
            <SelectItem value="maintenance">{t('AgentsPage.status.maintenance')}</SelectItem>
          </SelectContent>
        </Select>
        <Select value={typeFilter} onValueChange={setTypeFilter}>
          <SelectTrigger aria-label={t('common:filterLabels.type')} className="w-full sm:w-auto sm:min-w-[160px] sm:max-w-[280px]">
            <SelectValue placeholder={t('AgentsPage.toolbar.allTypes')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('AgentsPage.toolbar.allTypes')}</SelectItem>
            <SelectItem value="site">{t('AgentsPage.agentTypes.site')}</SelectItem>
            <SelectItem value="scanner">{t('AgentsPage.agentTypes.scanner')}</SelectItem>
            <SelectItem value="collector">{t('AgentsPage.agentTypes.collector')}</SelectItem>
            <SelectItem value="gateway">{t('AgentsPage.agentTypes.gateway')}</SelectItem>
          </SelectContent>
        </Select>
        {hasActiveFilters && (
          <Button variant="ghost" size="sm" onClick={handleClearFilters}>
            {t('AgentsPage.toolbar.clearFilters')}
          </Button>
        )}
      </PageToolbar>

      {/* Table */}
      <DataTable
        data={agents} searchQuery={searchQuery}
        columns={columns}
        isLoading={isLoading}
        selectable={mayWrite || mayApprove || mayDelete}
        onSelectionChange={setSelectedAgents}
        searchable={false}
        itemName={t('AgentsPage.itemNamePlural')}
        getRowId={(a) => a.id}
        emptyState={hasActiveFilters ? <NoResultsState searchQuery={searchQuery || undefined} onClear={handleClearFilters} /> : undefined}
      />

      {/* Recent activity across the fleet, surfaces scheduled-scan
          runs from every agent in the org. Pairs with the per-schedule
          run history dialog on the Site detail Agent tab. */}
      <FleetActivityPanel />

      {/* Bulk actions */}
      <BulkActionsBar
        selectedCount={selectedAgents.length}
        itemName={t('AgentsPage.itemNameSingular')}
        onClear={() => setSelectedAgents([])}
        actions={[
          {
            label: t('AgentsPage.bulk.approve.label'),
            icon: ShieldCheck,
            disabled: !selectedAgents.every((a) => mayWriteAt('agent:admin', a.site_id)),
            // One request per agent; a failure (already approved, for example) does not stop the others.
            onClick: async () =>
              finishBulk('approve', await Promise.allSettled(selectedAgents.map((a) => agentsApi.approve(a.id)))),
          },
          ...(selectedAgents.some((a) => a.is_enabled === false)
            ? [{
                label: t('AgentsPage.bulk.enable.label'),
                icon: CheckCircle,
                disabled: !selectedAgents.every((a) => mayWriteAt('agent:write', a.site_id)),
                onClick: () => void setEnabled(selectedAgents.filter((a) => a.is_enabled === false), true),
              }]
            : []),
          ...(selectedAgents.some((a) => a.is_enabled !== false)
            ? [{
                label: t('AgentsPage.bulk.disable.label'),
                icon: ShieldOff,
                disabled: !selectedAgents.every((a) => mayWriteAt('agent:write', a.site_id)),
                onClick: () => void setEnabled(selectedAgents.filter((a) => a.is_enabled !== false), false),
              }]
            : []),
          {
            label: t('AgentsPage.bulk.delete.label'),
            icon: Trash2,
            variant: 'destructive',
            disabled: !selectedAgents.every((a) => mayWriteAt('agent:delete', a.site_id)),
            onClick: async () => {
              const confirmed = await confirmAction({
                title: t('AgentsPage.bulk.delete.confirmTitle', { count: selectedAgents.length }),
                description: t('AgentsPage.bulk.delete.confirmBody'),
                count: selectedAgents.length,
                items: selectedAgents.map((a) => a.name),
                confirmLabel: t('AgentsPage.bulk.delete.confirmAction', { count: selectedAgents.length }),
                destructive: true,
              });
              if (!confirmed) return;
              finishBulk('delete', await Promise.allSettled(selectedAgents.map((a) => agentsApi.disconnect(a.id))));
            },
          },
        ]}
      />

      {/* Register Agent Dialog */}
      <RegisterAgentDialog
        open={registerDialogOpen}
        onOpenChange={setRegisterDialogOpen}
        sites={sites}
        sitesRead={sitesQuery}
        defaultSiteId={selectedSiteId}
      />

      {/* Hidden alert if data partially failed */}
      {agentsData == null && !isLoading && (
        <div className="rounded-lg border border-warning/30 bg-warning/5 px-4 py-3 text-sm flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 text-warning" />
          {t('AgentsPage.partialFailure')}
        </div>
      )}
    </div>
  );
}
