// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Gateway Orchestration Page
 *
 * Unified gateway orchestration with URL-based tab routing.
 * Manages canonical VLANs, distribution engine, drift detection,
 * VLAN templates, and imported resource dashboards.
 *
 * Tabs:
 *   /gateway                → Dashboard overview
 *   /gateway/vlans          → Canonical VLAN management
 *   /gateway/distribution   → Distribution log
 *   /gateway/drift          → Drift detection events
 *   /gateway/templates      → VLAN templates
 *   /gateway/firewall-rules → Imported firewall rules (read-only)
 *   /gateway/nat            → Imported NAT rules (read-only)
 *   /gateway/vpn            → Imported VPN tunnels (read-only)
 *   /gateway/interfaces     → Imported interfaces (read-only)
 *   /gateway/dhcp           → Imported DHCP leases (read-only)
 */

import { useState, useCallback, useMemo, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { z } from 'zod';
import { addressOk } from '@/lib/netInput';
import { useToast } from '@/hooks/use-toast';
import { useAskedRequest } from '@/hooks/useAskedRequest';
import { useConfirm } from '@/hooks';
import { useLocation, useNavigate, Link } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Router,
  BarChart3,
  Network,
  ArrowRightLeft,
  AlertTriangle,
  FileStack,
  Shield,
  Globe,
  Lock,
  Cable,
  Server,
  Plus,
  Trash2,
  CheckCircle,
  XCircle,
  Pencil,
  Play,
  RotateCcw,
  MoreHorizontal,
  Upload,
  ArrowDownToLine,
  RefreshCw,
  ChevronDown,
  ChevronRight,
  Loader2,
  Search,
} from 'lucide-react';
import { useMayRead, useMayWrite, useMayWriteAt, useWritableSites, ViewOnlyNote } from '@/components/auth/writeAccess';
import { RightsNote } from '@/pages/network/RightsNote';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { Badge } from '@/components/ui/badge';
import { typeLabel } from '@/components/ui/type-badge';
import { StatsGrid } from '@/components/ui/stats-grid';
import { FormDialog } from '@/components/ui/form-dialog';
import {
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Skeleton } from '@/components/ui/skeleton';
import { ErrorState, InlineErrorBanner } from '@/components/ui/empty-state';
import { cn } from '@/lib/utils';
import { relativeTimeOrNever } from '@/lib/relativeTime';
import { PageHeader } from '@/components/layout';
import { useSiteStore } from '@/stores/siteStore';
import {
  gatewayApi,
  gatewayOrchApi,
  sitePickerQuery,
  type CanonicalVLANResponse,
  type CanonicalVLANCreate,
  type CanonicalVLANUpdate,
  type DistributionResponse,
  type DriftEventResponse,
  type DriftNotChecked as DriftNotCheckedRow,
  type DriftSummaryResponse,
  type GatewayDashboardOverview,
  type VLANTemplateResponse,
  type VLANTemplateCreate,
  type ImportedFirewallRuleResponse,
  type ImportedNATRuleResponse,
  type ImportedVPNTunnelResponse,
  type ImportedInterfaceResponse,
  type ImportedDHCPLeaseResponse,
  type Site,
} from '@/lib/api';
import { formatLocale } from '@/lib/formatLocale';
import { getApiErrorMessage, isNotFoundError } from '@/lib/api/errors';
import { everyController } from '@/lib/api/everyRow';
import type { ApiSchemas } from '@/lib/api/generated';
import { DistributionSteps } from './DistributionSteps';
import { scrollBehavior } from '@/lib/motion';
import { DriftNotChecked } from './DriftNotChecked';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { useRememberedState } from '@/hooks/useRememberedState';
import { vpnTypeLabel } from '@/lib/vpnType';
import { formatPercent } from '@/lib/number';
import { ruleVerdict } from '@/lib/ruleAction';
import { Checkbox } from '@/components/ui/checkbox';
import { readBrainImport, readLimbDistribution } from './limbDistribution';

// =============================================================================
// Tab ↔ URL mapping
// =============================================================================

const BASE_PATH = '/firewall/orchestration';

const TAB_PATHS: Record<string, string> = {
  dashboard: BASE_PATH,
  vlans: `${BASE_PATH}/vlans`,
  distribution: `${BASE_PATH}/distribution`,
  drift: `${BASE_PATH}/drift`,
  templates: `${BASE_PATH}/templates`,
  reconciliation: `${BASE_PATH}/reconciliation`,
  'firewall-rules': `${BASE_PATH}/firewall-rules`,
  nat: `${BASE_PATH}/nat`,
  vpn: `${BASE_PATH}/vpn`,
  interfaces: `${BASE_PATH}/interfaces`,
  dhcp: `${BASE_PATH}/dhcp`,
};

const PATH_TO_TAB: Record<string, string> = {};
for (const [tab, path] of Object.entries(TAB_PATHS)) {
  PATH_TO_TAB[path] = tab;
}

function resolveTabFromPath(pathname: string): string {
  const clean = pathname.replace(/\/+$/, '') || BASE_PATH;
  if (PATH_TO_TAB[clean]) return PATH_TO_TAB[clean];
  return 'dashboard';
}

// =============================================================================
// Helpers
// =============================================================================

type TFunc = (key: string, options?: Record<string, unknown>) => string;

function severityBadge(severity: string) {
  const map: Record<string, string> = {
    critical: 'bg-destructive/10 text-destructive border-destructive/20',
    warning: 'bg-warning/10 text-warning border-warning/20',
    info: 'bg-info/10 text-info border-info/20',
  };
  return map[severity] || 'bg-muted text-muted-foreground';
}

function statusBadge(t: TFunc, status: string) {
  const map: Record<string, { cls: string; label: string }> = {
    pending: { cls: 'bg-warning/10 text-warning', label: t('GatewayPage.status.pending') },
    executing: { cls: 'bg-info/10 text-info', label: t('GatewayPage.status.executing') },
    completed: { cls: 'bg-success/10 text-success', label: t('GatewayPage.status.completed') },
    failed: { cls: 'bg-destructive/10 text-destructive', label: t('GatewayPage.status.failed') },
    rolled_back: { cls: 'bg-warning/10 text-warning', label: t('GatewayPage.status.rolledBack') },
  };
  return map[status] || { cls: 'bg-muted text-muted-foreground', label: status };
}

function purposeBadge(purpose: string) {
  // A colour per purpose (a category, not a state). The -400 text was written for the dark theme only: on the light
  // card amber, cyan, green and sky read at about 2:1, so light mode takes the -700 shade.
  const map: Record<string, string> = {
    general: 'bg-muted-foreground/10 text-muted-foreground',
    management: 'bg-purple-500/10 text-purple-700 dark:text-purple-400',
    iot: 'bg-cyan-500/10 text-cyan-700 dark:text-cyan-400',
    guest: 'bg-amber-500/10 text-amber-700 dark:text-amber-400',
    voip: 'bg-green-500/10 text-green-700 dark:text-green-400',
    cameras: 'bg-sky-500/10 text-sky-700 dark:text-sky-400',
    servers: 'bg-indigo-500/10 text-indigo-700 dark:text-indigo-400',
    dmz: 'bg-red-500/10 text-red-700 dark:text-red-400',
  };
  return map[purpose] || 'bg-muted text-muted-foreground';
}

/** VLANPurpose in app/modules/gateway/models.py; the create schema rejects anything else. */
const VLAN_PURPOSES = ['general', 'management', 'guest', 'iot', 'voip', 'cameras', 'servers', 'dmz'] as const;

/** An API enum value through i18n (GatewayPage.enums.<group>.<value>); unknown values fall back to a readable label. */
function enumLabel(t: (key: string, opts?: { defaultValue: string }) => string, group: string, value: string | null | undefined): string {
  if (!value) return '-';
  return t(`GatewayPage.enums.${group}.${value}`, { defaultValue: typeLabel(value) });
}

/** The alignment reply. The score is null once the backend stops scoring devices it could not read (SORT E113). */
type Alignment = Omit<ApiSchemas['AlignmentResponse'], 'score'> & { score: number | null };

/** The most rows each list may ask for (the `le=` of its route). Nothing here pages through the rest: only the rules
 *  query has an order, so an offset could repeat or skip rows. CutNote says when there are more. */
const LIST_LIMIT = {
  vlans: 500, distributions: 200, drift: 200, templates: 500,
  firewallRules: 1000, natRules: 1000, vpnTunnels: 500, interfaces: 1000, dhcpLeases: 2000,
} as const;

/** Says that a list is cut: it holds fewer rows than there are. */
function CutNote({ shown, total, items }: { shown: number; total: number | undefined; items: string }) {
  const { t } = useTranslation('gateway');
  if (total === undefined || total <= shown) return null;
  return (
    <p role="note" className="text-sm text-warning">
      {t('GatewayPage.list.cut', { shown: shown.toLocaleString(formatLocale()), total: total.toLocaleString(formatLocale()), items })}
    </p>
  );
}

/** On/off as an icon with a name, for the Enabled columns. */
function EnabledIcon({ on }: { on: boolean }) {
  const { t } = useTranslation('gateway');
  const label = on ? t('GatewayPage.common.on') : t('GatewayPage.common.off');
  return on
    ? <CheckCircle role="img" aria-label={label} className="h-4 w-4 text-success" />
    : <XCircle role="img" aria-label={label} className="h-4 w-4 text-muted-foreground" />;
}

// =============================================================================
// Main Page
// =============================================================================

/** A distribution that is waiting or still being made. */
const isUnderWay = (run?: { status?: string }) => run?.status === 'pending' || run?.status === 'executing';

const bringIntoView = (el: HTMLElement | null) => el?.scrollIntoView({ block: 'nearest', behavior: scrollBehavior() });

/**
 * The server's own rule (drift_service.py, _vlan_to_reapply): a distribution puts back a VLAN or a DHCP scope that is
 * missing. It takes nothing away, and it does not switch on a VLAN that is there but off: for those it answers 409.
 */
const canReapply = (event: DriftEventResponse) =>
  ['vlan', 'dhcp_scope'].includes(event.resource_type) && !['resource_added', 'resource_modified'].includes(event.drift_type);

export default function GatewayPage() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('gateway');
  // The server's own rules (modules/gateway/api): VLANs and templates, sending them to devices, the import, and drift.
  const mayManage = useMayWrite('gateway.manage_vlans');
  const mayDistribute = useMayWrite('gateway.distribute');
  const mayImport = useMayWrite('gateway.import');
  const mayDrift = useMayWrite('gateway.drift');
  // With all sites on screen the rows are of different sites, and the server asks for the row's own.
  const mayWriteAt = useMayWriteAt();
  // Its reads ask for the same right, which a viewer does not hold: then the page has no drift part.
  const mayReadDrift = useMayRead('gateway.drift');
  const viewOnly = !mayManage && !mayDistribute && !mayImport && !mayDrift;
  const location = useLocation();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const confirm = useConfirm();
  const ask = useAskedRequest();

  // ── Site context (global) ────────────────────────────────────────────
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const siteFilter = selectedSiteId ?? 'all';

  // ── State ────────────────────────────────────────────────────────────
  const [showCreateVlan, setShowCreateVlan] = useState(false);
  const [editingVlan, setEditingVlan] = useState<CanonicalVLANResponse | null>(null);
  const [showCreateTemplate, setShowCreateTemplate] = useState(false);
  const [applyingTemplate, setApplyingTemplate] = useState<VLANTemplateResponse | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [driftSeverityFilter, setDriftSeverityFilter] = useRememberedState<string>('driftSeverityFilter', 'all');
  const [driftResolutionFilter, setDriftResolutionFilter] = useRememberedState<string>('driftResolutionFilter', 'all');
  const [expandedDistId, setExpandedDistId] = useState<string | null>(null);
  // What the last drift check could not compare, and the site it was about.
  const [driftNotChecked, setDriftNotChecked] = useState<{ siteId: string; rows: DriftNotCheckedRow[] } | null>(null);

  // Derive active tab from URL
  const pathTab = resolveTabFromPath(location.pathname);
  const activeTab = pathTab === 'drift' && !mayReadDrift ? 'dashboard' : pathTab;
  /** Tabs with buttons that this account cannot use, while it may change something on another tab. */
  const offOnTab: Record<string, boolean> = {
    vlans: !mayManage,
    templates: !mayManage,
    distribution: !mayDistribute,
    drift: !mayDrift,
    reconciliation: !mayImport || !mayDistribute,
  };
  const handleTabChange = useCallback(
    (tab: string) => navigate(TAB_PATHS[tab] || BASE_PATH),
    [navigate],
  );

  const siteParam = siteFilter !== 'all' ? siteFilter : undefined;

  // ── Sites (for VLAN create dialog) ──────────────────────────────────
  // The shared site-list query: one key, one fetch, one page size (the bare ['sites'] key was
  // fetched at 20 here and at 100 on the VPN page, so the first page to load decided for all).
  const { data: sitesData, isError: sitesError } = useQuery(sitePickerQuery);
  const sites: Site[] = sitesData?.items ?? [];
  const writableSites = useWritableSites(sites);
  const siteNames = useMemo(
    () => new Map<string, string>((sitesData?.items ?? []).map((s: Site) => [s.id, s.name])),
    [sitesData],
  );

  /** With all sites on screen: the site of a row, for the lists that would not tell two sites' rows apart. */
  const siteOf = useCallback(
    (row: { site_id: string }) => (siteFilter === 'all' && siteNames.size > 1 ? siteNames.get(row.site_id) : undefined),
    [siteFilter, siteNames],
  );
  const siteColumn = useMemo(() => (siteFilter === 'all' && siteNames.size > 1 ? [{
    id: 'site',
    header: t('GatewayPage.distColumns.site'),
    accessorFn: siteOf,
    sortable: false,
    cell: (row: { site_id: string }): ReactNode => <span className="whitespace-nowrap text-sm">{siteOf(row) ?? '-'}</span>,
  }] : []), [t, siteFilter, siteNames, siteOf]);

  // ── Dashboard ────────────────────────────────────────────────────────
  const { data: overviewRes, isLoading: overviewLoading, isError: overviewError } = useQuery({
    queryKey: ['gateway', 'overview', siteParam],
    queryFn: () => gatewayOrchApi.getDashboardOverview({ site_id: siteParam }),
    enabled: activeTab === 'dashboard',
  });
  const overview: GatewayDashboardOverview = overviewRes?.data ?? {
    total_vlans: 0,
    total_role_maps: 0,
    total_distributions: 0,
    open_drift_events: 0,
  };

  const { data: driftSummaryRes, isError: driftSummaryError } = useQuery({
    queryKey: ['gateway', 'drift-summary', siteParam],
    queryFn: () => gatewayOrchApi.getDriftSummary({ site_id: siteParam }),
    enabled: mayReadDrift && (activeTab === 'dashboard' || activeTab === 'drift'),
  });
  // Until the summary has answered (and after a failed read), its counters read "-", not six zeros that say "no drift".
  const driftSummaryKnown = !!driftSummaryRes?.data;
  const driftSummary: DriftSummaryResponse = driftSummaryRes?.data ?? {
    total: 0, critical: 0, warning: 0, info: 0, pending: 0, resolved: 0,
  };

  // ── Canonical VLANs ──────────────────────────────────────────────────
  const { data: vlansRes, isLoading: vlansLoading, isError: vlansError, error: vlansLoadError, refetch: refetchVlans } = useQuery({
    queryKey: ['gateway', 'vlans', siteParam],
    queryFn: () => gatewayOrchApi.getVlans({ site_id: siteParam, limit: LIST_LIMIT.vlans }),
    // The distribution log names the VLAN of each run from this list.
    enabled: activeTab === 'vlans' || activeTab === 'distribution',
  });
  const vlans: CanonicalVLANResponse[] = vlansRes?.data?.items ?? [];
  const vlansById = useMemo(() => new Map((vlansRes?.data?.items ?? []).map((v) => [v.id, v])), [vlansRes]);
  const allVlansListed = !!vlansRes?.data && vlansRes.data.total <= vlansRes.data.items.length;

  // ── Distribution Records ─────────────────────────────────────────────
  const { data: distRes, isLoading: distLoading, isError: distError, error: distLoadError, refetch: refetchDist } = useQuery({
    queryKey: ['gateway', 'distribution', siteParam],
    queryFn: () => gatewayOrchApi.getDistributions({ site_id: siteParam, limit: LIST_LIMIT.distributions }),
    enabled: activeTab === 'distribution',
    refetchInterval: (query) => (query.state.data?.data?.items?.some(isUnderWay) ? 5_000 : false),
  });
  const distributions: DistributionResponse[] = distRes?.data?.items ?? [];

  // The expanded row's step details come from the DETAIL endpoint, not the
  // list. The list response has no step_results -- the field is optional on
  // the TS type, so reading it off a list row type-checked and was undefined
  // at runtime, and the expander rendered empty for every distribution. Which
  // tier failed, on which device, with what error is the whole point of the
  // log, and none of it was reachable.
  const { data: distDetailRes, isLoading: distDetailLoading, error: distDetailLoadError, refetch: refetchDistDetail } = useQuery({
    queryKey: ['gateway', 'distribution-detail', expandedDistId],
    queryFn: () => gatewayOrchApi.getDistribution(expandedDistId as string),
    enabled: !!expandedDistId,
    refetchInterval: (query) => (isUnderWay(query.state.data?.data) ? 5_000 : false),
  });

  // ── Drift Events ─────────────────────────────────────────────────────
  const { data: driftRes, isLoading: driftLoading, isError: driftError, error: driftLoadError, refetch: refetchDrift } = useQuery({
    queryKey: ['gateway', 'drift-events', siteParam],
    queryFn: () => gatewayOrchApi.getDriftEvents({ site_id: siteParam, limit: LIST_LIMIT.drift }),
    enabled: activeTab === 'drift',
  });
  const driftEvents: DriftEventResponse[] = driftRes?.data?.items ?? [];

  // ── Templates ────────────────────────────────────────────────────────
  const { data: templatesRes, isLoading: templatesLoading, isError: templatesError, error: templatesLoadError, refetch: refetchTemplates } = useQuery({
    queryKey: ['gateway', 'templates'],
    queryFn: () => gatewayOrchApi.getTemplates({ limit: LIST_LIMIT.templates }),
    enabled: activeTab === 'templates',
  });
  const templates: VLANTemplateResponse[] = templatesRes?.data?.items ?? [];

  // ── Imported Resources (dashboard tabs) ──────────────────────────────
  const { data: fwRulesRes, isLoading: fwRulesLoading, isError: fwRulesError, error: fwRulesLoadError, refetch: refetchFwRules } = useQuery({
    queryKey: ['gateway', 'firewall-rules', siteParam],
    queryFn: () => gatewayOrchApi.getFirewallRules({ site_id: siteParam, limit: LIST_LIMIT.firewallRules }),
    enabled: activeTab === 'firewall-rules',
  });
  const fwRules: ImportedFirewallRuleResponse[] = fwRulesRes?.data?.items ?? [];

  const { data: natRes, isLoading: natLoading, isError: natError, error: natLoadError, refetch: refetchNat } = useQuery({
    queryKey: ['gateway', 'nat-rules', siteParam],
    queryFn: () => gatewayOrchApi.getNatRules({ site_id: siteParam, limit: LIST_LIMIT.natRules }),
    enabled: activeTab === 'nat',
  });
  const natRules: ImportedNATRuleResponse[] = natRes?.data?.items ?? [];

  const { data: vpnRes, isLoading: vpnLoading, isError: vpnError, error: vpnLoadError, refetch: refetchVpn } = useQuery({
    queryKey: ['gateway', 'vpn-tunnels', siteParam],
    queryFn: () => gatewayOrchApi.getVpnTunnels({ site_id: siteParam, limit: LIST_LIMIT.vpnTunnels }),
    enabled: activeTab === 'vpn',
  });
  const vpnTunnels: ImportedVPNTunnelResponse[] = vpnRes?.data?.items ?? [];

  const { data: ifacesRes, isLoading: ifacesLoading, isError: ifacesError, error: ifacesLoadError, refetch: refetchIfaces } = useQuery({
    queryKey: ['gateway', 'interfaces', siteParam],
    queryFn: () => gatewayOrchApi.getInterfaces({ site_id: siteParam, limit: LIST_LIMIT.interfaces }),
    enabled: activeTab === 'interfaces',
  });
  const interfaces: ImportedInterfaceResponse[] = ifacesRes?.data?.items ?? [];

  const { data: dhcpRes, isLoading: dhcpLoading, isError: dhcpError, error: dhcpLoadError, refetch: refetchDhcp } = useQuery({
    queryKey: ['gateway', 'dhcp-leases', siteParam],
    queryFn: () => gatewayOrchApi.getDhcpLeases({ site_id: siteParam, limit: LIST_LIMIT.dhcpLeases }),
    enabled: activeTab === 'dhcp',
  });
  const dhcpLeases: ImportedDHCPLeaseResponse[] = dhcpRes?.data?.items ?? [];

  // The gateways the imported rows come from: a lease names its gateway by id. The other rows do since E448; on an
  // older server they do not, and those tabs only say how many gateways they cover.
  const { data: gatewaysRes } = useQuery({
    queryKey: ['fw-gateways', 'names', siteParam],
    queryFn: () => gatewayApi.getAll({ limit: 200, ...(siteParam ? { site_id: siteParam } : {}) }),
    enabled: ['firewall-rules', 'nat', 'vpn', 'interfaces', 'dhcp', 'reconciliation'].includes(activeTab),
  });
  const gatewayNames = useMemo(() => new Map((gatewaysRes?.data?.items ?? []).map((g) => [g.id, g.name])), [gatewaysRes]);
  const gatewayCount = gatewaysRes?.data?.total ?? 0;
  const allGatewaysNote = (rows: Array<{ device_id?: string }>) => gatewayCount > 1 && !rows.some((r) => r.device_id) ? (
    <p role="note" className="text-sm text-muted-foreground">
      {t('GatewayPage.list.allGateways', { gateways: gatewayCount })}
    </p>
  ) : null;
  /** The Gateway column: its search reads the name shown, not the id in the row. */
  const gatewayColumn = useMemo(() => ({
    id: 'gateway',
    header: t('GatewayPage.dhcpColumns.gateway'),
    accessorFn: (row: { device_id?: string }) => gatewayNames.get(row.device_id ?? ''),
    sortable: false,
    cell: ({ device_id: id }: { device_id?: string }): ReactNode => id
      ? <span className="text-sm" title={id}>{gatewayNames.get(id) ?? `${id.slice(0, 8)}…`}</span>
      : <span className="text-muted-foreground">-</span>,
  }), [t, gatewayNames]);
  /** The columns of an imported list, with the gateway of each row where the rows name it. */
  const withGateway = <T extends { device_id?: string }>(columns: DataTableColumn<T>[], rows: T[]): DataTableColumn<T>[] =>
    rows.some((r) => r.device_id)
      ? [...columns.slice(0, -1), gatewayColumn, ...columns.slice(-1)]
      : columns;

  // ── Reconciliation ──────────────────────────────────────────────────
  const { data: alignmentRes, isLoading: alignmentLoading, error: alignmentLoadError, refetch: refetchAlignment } = useQuery({
    queryKey: ['gateway', 'alignment', siteParam],
    queryFn: () => gatewayOrchApi.checkAlignment(siteParam!),
    enabled: activeTab === 'reconciliation' && !!siteParam,
  });
  const alignment = alignmentRes?.data as Alignment | undefined;
  // A limb can be a controller as well as a gateway, and the reply names both by id only.
  const { data: controllersRes } = useQuery({
    queryKey: ['controllers', 'for-alignment', siteParam],
    queryFn: () => everyController(siteParam),
    enabled: activeTab === 'reconciliation' && !!siteParam,
  });
  const alignedDevice = (id: string) => gatewayNames.get(id) ?? controllersRes?.items.find((c) => c.id === id)?.name;

  // Only the reads of the open tab: a failure on another one says nothing about this one. The reconciliation tab shows
  // its own error.
  const failedOnTab: Record<string, boolean> = {
    dashboard: overviewError || driftSummaryError,
    vlans: vlansError,
    distribution: distError || vlansError,
    drift: driftError || driftSummaryError,
    templates: templatesError,
    'firewall-rules': fwRulesError,
    nat: natError,
    vpn: vpnError,
    interfaces: ifacesError,
    dhcp: dhcpError,
  };
  const hasQueryError = !!failedOnTab[activeTab] || (sitesError && !sitesData);

  // ── Reconciliation Mutations ─────────────────────────────────────────
  const importFromBrainMutation = useMutation({
    mutationFn: ({ siteId, dryRun }: { siteId: string; dryRun: boolean }) =>
      gatewayOrchApi.importFromBrain(siteId, dryRun),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['gateway', 'vlans'] });
      queryClient.invalidateQueries({ queryKey: ['gateway', 'alignment'] });
      // It answers 200 with only `errors` when nothing was read (no brain, a timeout): that is a failure.
      const outcome = readBrainImport(res);
      const counts = { created: outcome.created, updated: outcome.updated, unchanged: outcome.unchanged };
      const reasons = outcome.errors.join('; ');
      const alone = outcome.notOnBrain.length > 0;
      const notOnBrain = alone ? ` ${t('GatewayPage.toast.importNotOnBrain', { vlans: outcome.notOnBrain.join(', ') })}` : '';
      if (outcome.kind === 'complete') {
        toast({ title: t('GatewayPage.toast.importComplete.title'), description: t('GatewayPage.toast.importComplete.description', counts) + notOnBrain, duration: alone ? 15000 : undefined });
      } else if (outcome.kind === 'partial') {
        toast({ title: t('GatewayPage.toast.importPartial.title'), description: t('GatewayPage.toast.importPartial.description', { ...counts, reasons }) + notOnBrain, variant: 'destructive', duration: 15000 });
      } else {
        toast({ title: t('GatewayPage.toast.importFailed.title'), description: t('GatewayPage.toast.importFailed.nothingImported', { reasons }), variant: 'destructive', duration: 15000 });
      }
    },
    onError: (err) => toast({ title: t('GatewayPage.toast.importFailed.title'), description: getApiErrorMessage(err, t('GatewayPage.toast.importFailed.description')), variant: 'destructive' }),
  });

  const distributeToLimbsMutation = useMutation({
    mutationFn: ({ siteId, vlanIds, dryRun, deviceIds }: { siteId: string; vlanIds?: number[]; dryRun?: boolean; deviceIds?: string[] }) =>
      gatewayOrchApi.distributeToLimbs(siteId, {
        vlan_ids: vlanIds,
        dry_run: dryRun,
        ...(deviceIds ? { device_ids: deviceIds } : {}),
      }),
    onSuccess: (res, vars) => {
      queryClient.invalidateQueries({ queryKey: ['gateway', 'alignment'] });
      // The reply answers 200 when some limbs refused: limbs that took the VLANs keep them. Say which failed,
      // with the reasons, and offer a retry of just those limbs when the reply names them.
      const outcome = readLimbDistribution(res);
      if (outcome.kind === 'complete') {
        toast({ title: t('GatewayPage.toast.distributionComplete.title'), description: t('GatewayPage.toast.distributionComplete.description') });
        return;
      }
      const reasons = outcome.errors.join('; ') || t('GatewayPage.toast.distributionPartial.noReason');
      if (outcome.kind === 'nothingSent') {
        toast({ title: t('GatewayPage.toast.distributionFailed.title'), description: t('GatewayPage.toast.distributionFailed.nothingSent', { reasons }), variant: 'destructive', duration: 15000 });
        return;
      }
      const failedDevices = outcome.failedDevices;
      // Writes whose answer was lost may be on the limb: said apart from the failed ones, and not retried.
      const unresolved = outcome.unresolved > 0
        ? ` ${t('GatewayPage.toast.distributionPartial.unresolved', { count: outcome.unresolved })}`
        : '';
      toast({
        title: outcome.kind === 'partial'
          ? t('GatewayPage.toast.distributionPartial.title')
          : t('GatewayPage.toast.distributionFailed.title'),
        description: (outcome.kind === 'partial'
          ? outcome.failed === 0 && outcome.unresolved === 0 && !failedDevices
            // Errors beside writes that all landed: no limb is known to have refused.
            ? t('GatewayPage.toast.distributionPartial.withErrors', { distributed: outcome.distributed, reasons })
            : t('GatewayPage.toast.distributionPartial.description', { distributed: outcome.distributed, failed: outcome.failed, reasons })
          : t('GatewayPage.toast.distributionPartial.noneTook', { reasons })) + unresolved,
        variant: 'destructive',
        // Long enough to read the reasons and reach Retry (the toast closes itself; 0 would close it at once).
        duration: 15000,
        action: failedDevices
          ? {
              label: t('GatewayPage.toast.distributionPartial.retry'),
              onClick: () => distributeToLimbsMutation.mutate({ siteId: vars.siteId, vlanIds: vars.vlanIds, deviceIds: failedDevices }),
            }
          : undefined,
      });
    },
    onError: (err) => toast({ title: t('GatewayPage.toast.distributionFailed.title'), description: getApiErrorMessage(err, t('GatewayPage.toast.distributionFailed.description')), variant: 'destructive' }),
  });

  // ── Mutations ────────────────────────────────────────────────────────
  const createVlanMutation = useMutation({
    mutationFn: (data: CanonicalVLANCreate) => gatewayOrchApi.createVlan(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['gateway', 'vlans'] });
      queryClient.invalidateQueries({ queryKey: ['gateway', 'overview'] });
      setShowCreateVlan(false);
    },
    onError: (err) => toast({ title: t('GatewayPage.toast.error'), description: getApiErrorMessage(err, t('GatewayPage.toast.createVlanFailed')), variant: 'destructive' }),
  });

  // The record only: the route stores the fields and sends nothing to a gateway. A refusal shows in the dialog.
  const updateVlanMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: CanonicalVLANUpdate }) => gatewayOrchApi.updateVlan(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['gateway', 'vlans'] });
      queryClient.invalidateQueries({ queryKey: ['gateway', 'alignment'] });
      setEditingVlan(null);
      toast({ title: t('GatewayPage.toast.vlanSavedTitle'), description: t('GatewayPage.toast.vlanSavedBody') });
    },
    onError: (err) => {
      if (isNotFoundError(err)) queryClient.invalidateQueries({ queryKey: ['gateway', 'vlans'] });
    },
  });

  const deleteVlanMutation = useMutation({
    mutationFn: (id: string) => ask((confirmed) => gatewayOrchApi.deleteVlan(id, confirmed)),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['gateway', 'vlans'] });
      queryClient.invalidateQueries({ queryKey: ['gateway', 'overview'] });
    },
    onError: (err) => toast({ title: t('GatewayPage.toast.error'), description: getApiErrorMessage(err, t('GatewayPage.toast.deleteVlanFailed')), variant: 'destructive' }),
  });

  // A distribution (and its retry) runs inline and answers with the finished record: say how it ended, with the
  // record's own error when a step failed.
  const distributionOutcome = (record?: { status?: string; error_message?: string | null }) => {
    if (record?.status === 'failed') {
      toast({
        title: t('GatewayPage.toast.distributionFailed.title'),
        description: record.error_message || t('GatewayPage.toast.distributionStepFailed'),
        variant: 'destructive',
      });
    } else if (record?.status === 'completed') {
      toast({ title: t('GatewayPage.toast.distributionDone') });
    }
  };

  /** Whatever the answer was: a run that failed or outlived its request is in the list too, and a rolled back one has
   *  another state in its details. */
  const readRunsAgain = () => void queryClient.invalidateQueries({ queryKey: ['gateway'] });

  const triggerDistMutation = useMutation({
    mutationFn: (data: { vlan_id: string; site_id: string }) =>
      ask((confirmed) => gatewayOrchApi.triggerDistribution(data, confirmed)),
    onSettled: readRunsAgain,
    onSuccess: (res) => {
      if (res === undefined) return;
      distributionOutcome(res?.data);
    },
    onError: (err) => toast({ title: t('GatewayPage.toast.error'), description: getApiErrorMessage(err, t('GatewayPage.toast.triggerDistributionFailed')), variant: 'destructive' }),
  });

  const resolveDriftMutation = useMutation({
    mutationFn: ({ id, resolution }: { id: string; resolution: 'reapply' | 'accept' | 'ignore' }) =>
      ask((confirmed) => gatewayOrchApi.resolveDriftEvent(id, { resolution }, confirmed)),
    // Also after a refusal: the event is gone (404, its VLAN or gateway was deleted) or somebody else resolved it
    // meanwhile (409), and the list still offered it. "Accept" on a missing VLAN changes the VLAN too.
    onSettled: readRunsAgain,
    onSuccess: (res, { resolution }) => {
      if (res === undefined) return;
      // "Re-apply" only asks for a new distribution of the event's VLAN, and the reply does not say whether one
      // started: nothing here may read as "the device was changed".
      toast({ title: t(`GatewayPage.toast.driftResolved.${resolution}.title`), description: t(`GatewayPage.toast.driftResolved.${resolution}.description`) });
    },
    onError: (err) => toast({ title: t('GatewayPage.toast.error'), description: getApiErrorMessage(err, t('GatewayPage.toast.resolveDriftFailed')), variant: 'destructive' }),
  });

  const createTemplateMutation = useMutation({
    mutationFn: (data: VLANTemplateCreate) => gatewayOrchApi.createTemplate(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['gateway', 'templates'] });
      setShowCreateTemplate(false);
    },
    onError: (err) => toast({ title: t('GatewayPage.toast.error'), description: getApiErrorMessage(err, t('GatewayPage.toast.createTemplateFailed')), variant: 'destructive' }),
  });

  const deleteTemplateMutation = useMutation({
    mutationFn: (id: string) => gatewayOrchApi.deleteTemplate(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['gateway', 'templates'] });
    },
    onError: (err) => toast({ title: t('GatewayPage.toast.error'), description: getApiErrorMessage(err, t('GatewayPage.toast.deleteTemplateFailed')), variant: 'destructive' }),
  });

  const applyTemplateMutation = useMutation({
    // A template has no DHCP address range (the server has no field for one), and most gateways refuse a VLAN with DHCP
    // on and no range. The range asked for here is saved on the new VLAN by a second request.
    mutationFn: async ({ template, siteId, range }: { template: VLANTemplateResponse; siteId: string; range?: DhcpRange }) => {
      const res = await gatewayOrchApi.applyTemplate(template.id, siteId);
      // The reply names the options of the template that the new VLAN does not have, in its message only.
      const leftOut = /without these DHCP options: ([^]+)$/.exec(res.data.message ?? '')?.[1];
      if (!range) return { rangeError: null, leftOut };
      try {
        await gatewayOrchApi.updateVlan(res.data.id, range);
        return { rangeError: null, leftOut };
      } catch (err) {
        return { rangeError: getApiErrorMessage(err, t('GatewayPage.toast.templateRangeFailedNoReason')), leftOut };
      }
    },
    onSuccess: ({ rangeError, leftOut }, { template, siteId, range }) => {
      queryClient.invalidateQueries({ queryKey: ['gateway', 'vlans'] });
      queryClient.invalidateQueries({ queryKey: ['gateway', 'overview'] });
      const vlan = `${template.vlan_id} ${template.name}`;
      const without = leftOut ? ` ${t('GatewayPage.toast.templateApplied.leftOut', { options: leftOut })}` : '';
      if (rangeError) {
        toast({
          title: t('GatewayPage.toast.templateRangeFailedTitle'),
          description: t('GatewayPage.toast.templateRangeFailedBody', { vlan, reason: rangeError }) + without,
          variant: 'destructive',
          duration: 15000,
        });
      } else {
        const noRange = template.dhcp_enabled && !range ? ` ${t('GatewayPage.toast.templateApplied.noRange')}` : '';
        toast({
          title: t('GatewayPage.toast.templateApplied.title'),
          description: t('GatewayPage.toast.templateApplied.description', { vlan, site: siteNames.get(siteId) ?? siteId }) + noRange + without,
          duration: leftOut ? 15000 : undefined,
        });
      }
      setApplyingTemplate(null);
    },
    onError: (err) => toast({ title: t('GatewayPage.toast.error'), description: getApiErrorMessage(err, t('GatewayPage.toast.createVlanFailed')), variant: 'destructive' }),
  });

  const triggerDriftCheckMutation = useMutation({
    mutationFn: (siteId: string) => gatewayOrchApi.triggerDriftCheck(siteId),
    onSuccess: (res, siteId) => {
      // The check runs inline and answers with the count of new drift events, and since E446 with what it could not
      // compare (`not_checked`). An older server answers the same zero for a device it could not read and for a site
      // without a role map, so there "none" says that too.
      const found = res?.data?.new_events ?? 0;
      const notChecked = res?.data?.not_checked;
      const unread = notChecked?.length ?? 0;
      setDriftNotChecked(unread > 0 ? { siteId, rows: notChecked! } : null);
      const unreadNote = unread > 0 ? t('GatewayPage.toast.driftCheckUnread', { count: unread }) : undefined;
      if (found) {
        toast({ title: t('GatewayPage.toast.driftCheckFound', { count: found }), description: unreadNote });
      } else if (unread > 0) {
        toast({ title: t('GatewayPage.toast.driftCheckIncomplete'), description: unreadNote, variant: 'destructive' });
      } else {
        toast({ title: t('GatewayPage.toast.driftCheckNone'), description: notChecked ? undefined : t('GatewayPage.toast.driftCheckNoneNote') });
      }
      queryClient.invalidateQueries({ queryKey: ['gateway', 'drift-events'] });
      queryClient.invalidateQueries({ queryKey: ['gateway', 'drift-summary'] });
      queryClient.invalidateQueries({ queryKey: ['gateway', 'overview'] });
    },
    onError: (err) => toast({ title: t('GatewayPage.toast.error'), description: getApiErrorMessage(err, t('GatewayPage.toast.triggerDriftCheckFailed')), variant: 'destructive' }),
  });

  // A refusal (400) is FreeSDN's own sentence (a record from before 27.01, a second retry of a removal), and a busy
  // site answers 409: the toast shows that sentence, not a generic failure.
  const retryDistMutation = useMutation({
    mutationFn: (id: string) => ask((confirmed) => gatewayOrchApi.retryDistribution(id, confirmed)),
    onSettled: readRunsAgain,
    onSuccess: (res) => {
      if (res === undefined) return;
      distributionOutcome(res?.data);
      if (res?.data?.id) setExpandedDistId(res.data.id);
    },
    onError: (err) => toast({ title: t('GatewayPage.toast.error'), description: getApiErrorMessage(err, t('GatewayPage.toast.retryDistributionFailed')), variant: 'destructive' }),
  });

  // Rollback (27.01, 28fde7cc1) removes from the devices only what this distribution created; what was already
  // there stays, and the removal is a new record of its own.
  const rollbackDistMutation = useMutation({
    mutationFn: (id: string) => ask((confirmed) => gatewayOrchApi.rollbackDistribution(id, confirmed)),
    onSettled: readRunsAgain,
    onSuccess: (res) => {
      if (res === undefined) return;
      // The removal runs inline and answers with its own record. A completed one can still have left things in
      // place, and the reply has no steps, so "finished" points to them.
      if (res?.data?.status === 'failed') {
        toast({
          title: t('GatewayPage.toast.rollbackRunFailed'),
          description: res.data.error_message || t('GatewayPage.toast.distributionStepFailed'),
          variant: 'destructive',
        });
      } else {
        toast({ title: t('GatewayPage.toast.rollbackFinished.title'), description: t('GatewayPage.toast.rollbackFinished.description') });
      }
      if (res?.data?.id) setExpandedDistId(res.data.id);
    },
    onError: (err) => toast({ title: t('GatewayPage.toast.error'), description: getApiErrorMessage(err, t('GatewayPage.toast.rollbackFailed')), variant: 'destructive' }),
  });


  // =====================================================================
  // Render: Dashboard
  // =====================================================================

  function renderDashboard() {
    if (overviewLoading) {
      return (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <Skeleton key={i} className="h-28 rounded-xl" />
          ))}
        </div>
      );
    }

    return (
      <div className="space-y-6">
        {/* Stats */}
        <StatsGrid
          columns={4}
          unavailable={!overviewRes?.data}
          stats={[
            {
              title: t('GatewayPage.dashboard.stats.canonicalVlans'),
              value: overview.total_vlans,
              icon: Network,
              variant: 'primary',
            },
            {
              title: t('GatewayPage.dashboard.stats.siteRoleMaps'),
              value: overview.total_role_maps,
              icon: Server,
              variant: 'primary',
            },
            {
              title: t('GatewayPage.dashboard.stats.distributions'),
              value: overview.total_distributions,
              icon: ArrowRightLeft,
              variant: 'primary',
            },
            {
              title: t('GatewayPage.dashboard.stats.openDriftEvents'),
              value: overview.open_drift_events,
              icon: AlertTriangle,
              variant: overview.open_drift_events > 0 ? 'warning' : 'default',
            },
          ]}
        />

        {/* Drift Summary */}
        {mayReadDrift && (
          <Card>
            <CardHeader>
              <CardTitle className="text-lg">{t('GatewayPage.dashboard.driftSummary.title')}</CardTitle>
              <CardDescription>{t('GatewayPage.dashboard.driftSummary.description')}</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4">
                {([
                  [t('GatewayPage.driftSummary.total'), driftSummary.total, 'text-foreground'],
                  [t('GatewayPage.driftSummary.critical'), driftSummary.critical, 'text-destructive'],
                  [t('GatewayPage.driftSummary.warning'), driftSummary.warning, 'text-warning'],
                  [t('GatewayPage.driftSummary.info'), driftSummary.info, 'text-info'],
                  [t('GatewayPage.driftSummary.pending'), driftSummary.pending, 'text-warning'],
                  [t('GatewayPage.driftSummary.resolved'), driftSummary.resolved, 'text-success'],
                ] as const).map(([label, val, color]) => (
                  <div key={label} className="text-center">
                    <p className={cn('text-2xl font-bold', driftSummaryKnown ? color : 'text-muted-foreground')}>{driftSummaryKnown ? val : '-'}</p>
                    <p className="text-xs text-muted-foreground">{label}</p>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        )}

        {/* Quick Actions */}
        <Card>
          <CardHeader>
            <CardTitle className="text-lg">{t('GatewayPage.dashboard.quickActions.title')}</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex flex-wrap gap-3">
              <Button variant="outline" size="sm" onClick={() => handleTabChange('vlans')}>
                <Network className="h-4 w-4 mr-2" />
                {t('GatewayPage.dashboard.quickActions.manageVlans')}
              </Button>
              <Button variant="outline" size="sm" asChild>
                <Link to="/firewall/orchestration/import">
                  <Upload className="h-4 w-4 mr-2" />
                  {t('GatewayPage.dashboard.quickActions.importWizard')}
                </Link>
              </Button>
              <Button variant="outline" size="sm" onClick={() => handleTabChange('templates')}>
                <FileStack className="h-4 w-4 mr-2" />
                {t('GatewayPage.dashboard.quickActions.vlanTemplates')}
              </Button>
              {mayReadDrift && (
                <Button variant="outline" size="sm" onClick={() => handleTabChange('drift')}>
                  <AlertTriangle className="h-4 w-4 mr-2" />
                  {t('GatewayPage.dashboard.quickActions.driftEvents')}
                </Button>
              )}
            </div>
          </CardContent>
        </Card>
      </div>
    );
  }

  // =====================================================================
  // Render: Canonical VLANs
  // =====================================================================

  const vlanColumns: DataTableColumn<CanonicalVLANResponse>[] = useMemo(
    () => [
      {
        id: 'vlan_id',
        accessorKey: 'vlan_id',
        header: t('GatewayPage.vlanColumns.vlan'),
        cell: (row: CanonicalVLANResponse) => (
          <span className="font-mono font-medium">{row.vlan_id}</span>
        ),
        sortable: true,
      },
      {
        id: 'name',
        accessorKey: 'name',
        header: t('GatewayPage.vlanColumns.name'),
        cell: (row: CanonicalVLANResponse) => (
          <div className="max-sm:min-w-36">
            <p className="font-medium">{row.name}</p>
            {row.description && (
              <p title={row.description} className="text-xs text-muted-foreground max-w-[200px] break-words sm:truncate">{row.description}</p>
            )}
          </div>
        ),
        sortable: true,
      },
      ...siteColumn,
      {
        id: 'subnet',
        header: t('GatewayPage.vlanColumns.subnet'),
        cell: (row: CanonicalVLANResponse) => <span className="font-mono text-sm">{row.subnet}</span>,
      },
      {
        id: 'gateway_ip',
        header: t('GatewayPage.vlanColumns.gateway'),
        cell: (row: CanonicalVLANResponse) => <span className="font-mono text-sm">{row.gateway_ip}</span>,
      },
      {
        id: 'purpose',
        header: t('GatewayPage.vlanColumns.purpose'),
        cell: (row: CanonicalVLANResponse) => (
          <Badge variant="outline" className={purposeBadge(row.purpose)}>
            {enumLabel(t, 'purpose', row.purpose)}
          </Badge>
        ),
      },
      {
        id: 'dhcp_enabled',
        header: t('GatewayPage.vlanColumns.dhcp'),
        cell: (row: CanonicalVLANResponse) =>
          row.dhcp_enabled ? (
            <Badge variant="outline" className="bg-success/10 text-success">{t('GatewayPage.common.on')}</Badge>
          ) : (
            <Badge variant="outline" className="bg-muted text-muted-foreground">{t('GatewayPage.common.off')}</Badge>
          ),
      },
      {
        id: 'management_state',
        header: t('GatewayPage.vlanColumns.state'),
        cell: (row: CanonicalVLANResponse) => (
          <Badge variant="outline">{enumLabel(t, 'managementState', row.management_state)}</Badge>
        ),
      },
      {
        id: 'actions',
        header: '',
        cell: (row: CanonicalVLANResponse) => (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button aria-label={t('GatewayPage.common.actionsFor', { name: [`${row.vlan_id} ${row.name}`, siteOf(row)].filter(Boolean).join(' · ') })} title={t('common:moreActions')} variant="ghost" size="icon" className="h-8 w-8">
                <MoreHorizontal className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem disabled={!mayWriteAt('gateway.distribute', row.site_id) || triggerDistMutation.isPending} onClick={() => triggerDistMutation.mutate({ vlan_id: row.id, site_id: row.site_id })}>
                <Play className="h-4 w-4 mr-2" />
                {t('GatewayPage.vlanActions.distribute')}
              </DropdownMenuItem>
              <DropdownMenuItem disabled={!mayWriteAt('gateway.manage_vlans', row.site_id)} onClick={() => setEditingVlan(row)}>
                <Pencil className="h-4 w-4 mr-2" />
                {t('GatewayPage.vlanActions.edit')}
              </DropdownMenuItem>
              {/* No retract here: a distributed VLAN is removed from the devices by rolling back its
                  distribution in the Distribution log, which removes only what that distribution created.
                  The old VLAN-row retract posted to a nonexistent /distribution/retract route. */}
              <DropdownMenuSeparator />
              <DropdownMenuItem
                disabled={!mayWriteAt('gateway.manage_vlans', row.site_id)}
                className="text-destructive"
                onClick={async () => {
                  const ok = await confirm({
                    title: t('GatewayPage.vlanActions.deleteTitle', { vlanId: row.vlan_id, name: row.name }),
                    description: t('GatewayPage.vlanActions.deleteBody'),
                    items: [[`${row.vlan_id} ${row.name}`, siteOf(row)].filter(Boolean).join(' · ')],
                    confirmLabel: t('GatewayPage.vlanActions.deleteAction'),
                    destructive: true,
                  });
                  if (ok) {
                    deleteVlanMutation.mutate(row.id);
                  }
                }}
              >
                <Trash2 className="h-4 w-4 mr-2" />
                {t('GatewayPage.vlanActions.delete')}
              </DropdownMenuItem>
              <RightsNote
                inMenu
                show={!viewOnly && !(mayWriteAt('gateway.manage_vlans', row.site_id) && mayWriteAt('gateway.distribute', row.site_id))}
              />
            </DropdownMenuContent>
          </DropdownMenu>
        ),
      },
    ],
    [t, confirm, triggerDistMutation, deleteVlanMutation, mayWriteAt, viewOnly, siteOf, siteColumn],
  );

  function renderVlans() {
    return (
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Input
              placeholder={t('GatewayPage.vlans.searchPlaceholder')}
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              aria-label={t('GatewayPage.vlans.searchPlaceholder')}
              className="w-full sm:w-64"
            />
          </div>
          <Button disabled={!mayManage} onClick={() => setShowCreateVlan(true)}>
            <Plus className="h-4 w-4 mr-2" />
            {t('GatewayPage.vlans.createVlan')}
          </Button>
        </div>

        <CutNote shown={vlans.length} total={vlansRes?.data?.total} items={t('GatewayPage.itemNames.vlans')} />

        <DataTable
          columns={vlanColumns}
          data={vlans.filter(
            (v) =>
              !searchQuery ||
              (v.name ?? '').toLowerCase().includes(searchQuery.toLowerCase()) ||
              String(v.vlan_id).includes(searchQuery),
          )}
          searchable={false}
          searchQuery={searchQuery}
          itemName={t('GatewayPage.itemNames.vlans')}
          isLoading={vlansLoading}
          error={vlansLoadError}
          onRetry={() => void refetchVlans()}
        />
      </div>
    );
  }

  // =====================================================================
  // Render: Distribution Log
  // =====================================================================

  /** The VLAN a run is about, by name: the reply has only its id. */
  const distVlanLabel = useCallback((row: DistributionResponse): string => {
    const vlan = vlansById.get(row.resource_id);
    if (vlan) return `${vlan.vlan_id} ${vlan.name}`;
    if (row.resource_type === 'vlan' && allVlansListed) return t('GatewayPage.distribution.deletedVlan');
    return row.resource_id ? `${row.resource_id.slice(0, 8)}…` : '-';
  }, [vlansById, allVlansListed, t]);

  /** A run in words, for the names of its row's buttons: one VLAN has several. */
  const distRunLabel = useCallback((row: DistributionResponse): string => [
    distVlanLabel(row), enumLabel(t, 'action', row.action), siteNames.get(row.site_id), row.started_at && relativeTimeOrNever(row.started_at),
  ].filter(Boolean).join(' · '), [distVlanLabel, siteNames, t]);

  const distColumns: DataTableColumn<DistributionResponse>[] = useMemo(
    () => [
      {
        id: 'expand',
        header: '',
        cell: (row: DistributionResponse) => (
          <Button aria-label={t('GatewayPage.distActions.stepsOf', { name: distRunLabel(row) })} aria-expanded={expandedDistId === row.id}
            variant="ghost"
            size="icon"
            className="h-6 w-6"
            onClick={(e) => { e.stopPropagation(); setExpandedDistId(expandedDistId === row.id ? null : row.id); }}
          >
            {expandedDistId === row.id ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
          </Button>
        ),
      },
      {
        id: 'resource_type',
        header: t('GatewayPage.distColumns.resource'),
        cell: (row: DistributionResponse) => (
          <Badge variant="outline">{enumLabel(t, 'resourceType', row.resource_type)}</Badge>
        ),
      },
      {
        id: 'vlan',
        header: t('GatewayPage.distColumns.vlan'),
        accessorFn: distVlanLabel,
        sortable: false,
        cell: (row: DistributionResponse) => (
          <span className="text-sm font-medium" title={row.resource_id}>{distVlanLabel(row)}</span>
        ),
      },
      {
        id: 'site',
        header: t('GatewayPage.distColumns.site'),
        accessorFn: (row: DistributionResponse) => siteNames.get(row.site_id),
        sortable: false,
        cell: (row: DistributionResponse) => <span className="text-sm">{siteNames.get(row.site_id) ?? '-'}</span>,
      },
      {
        id: 'action',
        header: t('GatewayPage.distColumns.action'),
        accessorFn: (row: DistributionResponse) => enumLabel(t, 'action', row.action),
        sortable: false,
        cell: (row: DistributionResponse) => (
          <span className="whitespace-nowrap font-medium">{enumLabel(t, 'action', row.action)}</span>
        ),
      },
      {
        id: 'status',
        header: t('GatewayPage.distColumns.status'),
        accessorFn: (row: DistributionResponse) => statusBadge(t, row.status).label,
        sortable: false,
        cell: (row: DistributionResponse) => {
          const s = statusBadge(t, row.status);
          return <Badge variant="outline" className={cn('whitespace-nowrap', s.cls)}>{s.label}</Badge>;
        },
      },
      {
        id: 'started_at',
        header: t('GatewayPage.distColumns.started'),
        cell: (row: DistributionResponse) => (
          <span className="whitespace-nowrap text-sm text-muted-foreground">{row.started_at ? relativeTimeOrNever(row.started_at) : '-'}</span>
        ),
        sortable: true,
      },
      {
        id: 'completed_at',
        header: t('GatewayPage.distColumns.completed'),
        cell: (row: DistributionResponse) => (
          <span className="whitespace-nowrap text-sm text-muted-foreground">{row.completed_at ? relativeTimeOrNever(row.completed_at) : '-'}</span>
        ),
      },
      {
        id: 'error_message',
        header: t('GatewayPage.distColumns.error'),
        cell: (row: DistributionResponse) =>
          row.error_message ? (
            <span className="text-xs text-destructive line-clamp-3 break-words min-w-44 max-w-xs" title={row.error_message}>{row.error_message}</span>
          ) : (
            <span className="text-muted-foreground">-</span>
          ),
      },
      {
        id: 'actions',
        header: '',
        cell: (row: DistributionResponse) => {
          // Retry: a failed distribution, or a failed removal (it retries what is still left). Rollback: a VLAN
          // create that completed or failed. After its rollback the server refuses both, also when that left
          // something in place and the status stayed "completed"; what is left is retried from the removal's entry.
          const undone = row.rollback_executed === true;
          const canRetry = row.status === 'failed' && ((row.action === 'create' && !undone) || row.action === 'delete');
          const canRollback = row.resource_type === 'vlan' && row.action === 'create' && !undone
            && (row.status === 'completed' || row.status === 'failed');
          if (!canRetry && !canRollback) return null;
          return (
            <div className="flex justify-end gap-1">
              {canRetry && (
                <Button disabled={!mayWriteAt('gateway.distribute', row.site_id) || retryDistMutation.isPending} aria-label={t('GatewayPage.distActions.retryNamed', { name: distRunLabel(row) })} variant="ghost" size="sm" onClick={() => retryDistMutation.mutate(row.id)}>
                  {retryDistMutation.isPending ? <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5 mr-1" />} {t('GatewayPage.distActions.retry')}
                </Button>
              )}
              {canRollback && (
                <Button
                  disabled={!mayWriteAt('gateway.distribute', row.site_id) || rollbackDistMutation.isPending}
                  aria-label={t('GatewayPage.distActions.rollbackNamed', { name: distRunLabel(row) })}
                  variant="ghost"
                  size="sm"
                  onClick={async () => {
                    const ok = await confirm({
                      title: t('GatewayPage.distActions.rollbackTitle'),
                      description: t('GatewayPage.distActions.rollbackBody'),
                      items: [[distVlanLabel(row), siteNames.get(row.site_id)].filter(Boolean).join(' · ')],
                      confirmLabel: t('GatewayPage.distActions.rollback'),
                      destructive: true,
                    });
                    if (ok) rollbackDistMutation.mutate(row.id);
                  }}
                >
                  {rollbackDistMutation.isPending ? <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" /> : <RotateCcw className="h-3.5 w-3.5 mr-1" />} {t('GatewayPage.distActions.rollback')}
                </Button>
              )}
            </div>
          );
        },
      },
    ],
    [t, expandedDistId, retryDistMutation, rollbackDistMutation, confirm, distVlanLabel, distRunLabel, siteNames, mayWriteAt],
  );

  function renderDistribution() {
    return (
      <div className="space-y-4">
        <CutNote shown={distributions.length} total={distRes?.data?.total} items={t('GatewayPage.itemNames.distributions')} />
        <DataTable
          itemName={t('GatewayPage.itemNames.distributions')}
          columns={distColumns}
          data={distributions}
          isLoading={distLoading}
          error={distLoadError}
          onRetry={() => void refetchDist()}
        />

        {/* Expanded step details, under the whole list: brought into view when a run is opened and when its steps arrive */}
        <div key={`${expandedDistId}:${distDetailLoading}`} ref={expandedDistId ? bringIntoView : undefined} className="scroll-my-20">
        {expandedDistId && (() => {
          // Prefer the fetched detail; fall back to the list row purely for
          // the header labels while the detail request is in flight.
          const listRow = distributions.find((d) => d.id === expandedDistId);
          const dist = distDetailRes?.data ?? listRow;
          if (!dist) return null;
          if (distDetailLoading && !dist.step_results?.length) {
            return (
              <Card className="border-dashed">
                <CardContent className="px-4 py-3 text-sm text-muted-foreground">
                  {t('GatewayPage.distribution.loadingSteps')}
                </CardContent>
              </Card>
            );
          }
          if (!dist.step_results?.length) {
            return distDetailLoadError ? (
              <ErrorState variant="card" error={distDetailLoadError} onRetry={() => void refetchDistDetail()} />
            ) : (
              <Card className="border-dashed">
                <CardContent noOffset className="px-4 py-3 text-sm text-muted-foreground">
                  {t('GatewayPage.distribution.noSteps')}
                </CardContent>
              </Card>
            );
          }
          return (
            <Card className="border-dashed">
              <CardHeader className="py-3 px-4">
                <CardTitle className="text-sm">{t('GatewayPage.distribution.stepDetails', { action: enumLabel(t, 'action', dist.action), resource: vlansById.has(dist.resource_id) ? `${enumLabel(t, 'resourceType', dist.resource_type)} ${distVlanLabel(dist)}` : enumLabel(t, 'resourceType', dist.resource_type) })}</CardTitle>
              </CardHeader>
              <CardContent className="px-4 pb-4 space-y-3">
                {/* A removal names the distribution it rolls back; a retried removal, the removal it retries. */}
                {(['rolls_back', 'retries'] as const).map((key) => {
                  const other = typeof dist.plan?.[key] === 'string' ? (dist.plan[key] as string) : null;
                  if (!other) return null;
                  return (
                    <p key={key} className="text-xs text-muted-foreground">
                      {t(key === 'rolls_back' ? 'GatewayPage.distribution.rollsBack' : 'GatewayPage.distribution.retries')}{' '}
                      <Button variant="link" size="sm" className="h-auto p-0 font-mono text-xs" onClick={() => setExpandedDistId(other)}>
                        {other.slice(0, 8)}
                      </Button>
                    </p>
                  );
                })}
                <DistributionSteps steps={dist.step_results} actionLabel={(action) => enumLabel(t, 'action', action)} />
              </CardContent>
            </Card>
          );
        })()}
        </div>
      </div>
    );
  }

  // =====================================================================
  // Render: Drift Events
  // =====================================================================

  const driftColumns: DataTableColumn<DriftEventResponse>[] = useMemo(
    () => [
      {
        id: 'severity',
        header: t('GatewayPage.driftColumns.severity'),
        cell: (row: DriftEventResponse) => (
          <Badge variant="outline" className={severityBadge(row.severity)}>
            {enumLabel(t, 'severity', row.severity)}
          </Badge>
        ),
        accessorFn: (row: DriftEventResponse) => enumLabel(t, 'severity', row.severity),
        sortable: false,
      },
      {
        id: 'drift_type',
        header: t('GatewayPage.driftColumns.type'),
        accessorFn: (row: DriftEventResponse) => enumLabel(t, 'driftType', row.drift_type),
        sortable: false,
        cell: (row: DriftEventResponse) => (
          <span className="text-sm break-keep">{enumLabel(t, 'driftType', row.drift_type)}</span>
        ),
      },
      {
        id: 'resource_type',
        header: t('GatewayPage.driftColumns.resource'),
        cell: (row: DriftEventResponse) => (
          <Badge variant="outline">{enumLabel(t, 'resourceType', row.resource_type)}</Badge>
        ),
      },
      ...siteColumn,
      {
        id: 'message',
        header: t('GatewayPage.driftColumns.message'),
        cell: (row: DriftEventResponse) => (
          <p className="text-sm line-clamp-3 break-words min-w-48 max-w-[300px]" title={row.message}>{row.message}</p>
        ),
      },
      {
        id: 'resolution',
        header: t('GatewayPage.driftColumns.resolution'),
        accessorFn: (row: DriftEventResponse) => row.resolution === 'pending' ? t('GatewayPage.status.pending') : enumLabel(t, 'resolution', row.resolution),
        sortable: false,
        cell: (row: DriftEventResponse) => {
          if (row.resolution === 'pending') {
            return <Badge variant="outline" className="bg-warning/10 text-warning">{t('GatewayPage.status.pending')}</Badge>;
          }
          return <Badge variant="outline" className="bg-success/10 text-success">{enumLabel(t, 'resolution', row.resolution)}</Badge>;
        },
      },
      {
        id: 'created_at',
        header: t('GatewayPage.driftColumns.detected'),
        cell: (row: DriftEventResponse) => (
          <span className="text-sm text-muted-foreground">{relativeTimeOrNever(row.created_at)}</span>
        ),
        sortable: true,
      },
      {
        id: 'actions',
        header: '',
        cell: (row: DriftEventResponse) =>
          row.resolution === 'pending' ? (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button aria-label={t('GatewayPage.common.actionsFor', { name: [row.message, siteOf(row)].filter(Boolean).join(' · ') })} title={t('common:moreActions')} variant="ghost" size="icon" className="h-8 w-8">
                  <MoreHorizontal className="h-4 w-4" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                {canReapply(row) && (
                  <DropdownMenuItem disabled={!mayWriteAt('gateway.drift', row.site_id) || !mayWriteAt('gateway.distribute', row.site_id) || resolveDriftMutation.isPending} onClick={() => resolveDriftMutation.mutate({ id: row.id, resolution: 'reapply' })}>
                    <RotateCcw className="h-4 w-4 mr-2" />
                    {t('GatewayPage.driftActions.reapply')}
                  </DropdownMenuItem>
                )}
                <DropdownMenuItem disabled={!mayWriteAt('gateway.drift', row.site_id) || resolveDriftMutation.isPending} onClick={() => resolveDriftMutation.mutate({ id: row.id, resolution: 'accept' })}>
                  <CheckCircle className="h-4 w-4 mr-2" />
                  {t('GatewayPage.driftActions.accept')}
                </DropdownMenuItem>
                <DropdownMenuItem disabled={!mayWriteAt('gateway.drift', row.site_id) || resolveDriftMutation.isPending} onClick={() => resolveDriftMutation.mutate({ id: row.id, resolution: 'ignore' })}>
                  <XCircle className="h-4 w-4 mr-2" />
                  {t('GatewayPage.driftActions.ignore')}
                </DropdownMenuItem>
                <RightsNote
                  inMenu
                  show={!viewOnly && !(mayWriteAt('gateway.drift', row.site_id) && (!canReapply(row) || mayWriteAt('gateway.distribute', row.site_id)))}
                />
              </DropdownMenuContent>
            </DropdownMenu>
          ) : null,
      },
    ],
    [t, resolveDriftMutation, mayWriteAt, viewOnly, siteOf, siteColumn],
  );

  function renderDrift() {
    const filteredDriftEvents = driftEvents.filter((e) => {
      if (driftSeverityFilter !== 'all' && e.severity !== driftSeverityFilter) return false;
      if (driftResolutionFilter === 'pending' && e.resolution !== 'pending') return false;
      if (driftResolutionFilter === 'resolved' && e.resolution === 'pending') return false;
      return true;
    });

    return (
      <div className="space-y-4">
        {/* Header with drift check button */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <Select value={driftSeverityFilter} onValueChange={setDriftSeverityFilter}>
              <SelectTrigger aria-label={t('common:filterLabels.severity')} className="w-auto min-w-[130px] max-w-[280px]">
                <SelectValue placeholder={t('GatewayPage.drift.severityPlaceholder')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('GatewayPage.drift.allSeverity')}</SelectItem>
                <SelectItem value="critical">{t('GatewayPage.driftSummary.critical')}</SelectItem>
                <SelectItem value="warning">{t('GatewayPage.driftSummary.warning')}</SelectItem>
                <SelectItem value="info">{t('GatewayPage.driftSummary.info')}</SelectItem>
              </SelectContent>
            </Select>
            <Select value={driftResolutionFilter} onValueChange={setDriftResolutionFilter}>
              <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-auto min-w-[130px] max-w-[280px]">
                <SelectValue placeholder={t('GatewayPage.drift.resolutionPlaceholder')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('GatewayPage.drift.allStatus')}</SelectItem>
                <SelectItem value="pending">{t('GatewayPage.status.pending')}</SelectItem>
                <SelectItem value="resolved">{t('GatewayPage.driftSummary.resolved')}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <Button
            onClick={() => {
              if (siteFilter !== 'all') {
                triggerDriftCheckMutation.mutate(siteFilter);
              }
            }}
            disabled={!mayDrift || siteFilter === 'all' || triggerDriftCheckMutation.isPending}
            variant="outline"
          >
            {triggerDriftCheckMutation.isPending ? (
              <Loader2 className="h-4 w-4 mr-2 animate-spin" />
            ) : (
              <Search className="h-4 w-4 mr-2" />
            )}
            {t('GatewayPage.drift.runDriftCheck')}
          </Button>
        </div>

        {/* Drift summary mini-cards */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
          {([
            [t('GatewayPage.driftSummary.total'), driftSummary.total, 'text-foreground'],
            [t('GatewayPage.driftSummary.critical'), driftSummary.critical, 'text-destructive'],
            [t('GatewayPage.driftSummary.warning'), driftSummary.warning, 'text-warning'],
            [t('GatewayPage.driftSummary.info'), driftSummary.info, 'text-info'],
            [t('GatewayPage.driftSummary.pending'), driftSummary.pending, 'text-warning'],
            [t('GatewayPage.driftSummary.resolved'), driftSummary.resolved, 'text-success'],
          ] as const).map(([label, val, color]) => (
            <Card key={label}>
              <CardContent noOffset className="p-3 text-center">
                <p className={cn('text-xl font-bold', driftSummaryKnown ? color : 'text-muted-foreground')}>{driftSummaryKnown ? val : '-'}</p>
                <p className="text-xs text-muted-foreground">{label}</p>
              </CardContent>
            </Card>
          ))}
        </div>

        {siteFilter === 'all' && (
          <p className="text-xs text-muted-foreground text-center">{t('GatewayPage.drift.selectSiteHint')}</p>
        )}

        {driftNotChecked && driftNotChecked.siteId === siteFilter && <DriftNotChecked rows={driftNotChecked.rows} />}

        <CutNote shown={driftEvents.length} total={driftRes?.data?.total} items={t('GatewayPage.itemNames.driftEvents')} />
        <DataTable
          itemName={t('GatewayPage.itemNames.driftEvents')}
          columns={driftColumns}
          data={filteredDriftEvents}
          isLoading={driftLoading}
          error={driftLoadError}
          onRetry={() => void refetchDrift()}
        />
      </div>
    );
  }

  // =====================================================================
  // Render: VLAN Templates
  // =====================================================================

  const templateColumns: DataTableColumn<VLANTemplateResponse>[] = useMemo(
    () => [
      {
        id: 'name',
        header: t('GatewayPage.templateColumns.name'),
        cell: (row: VLANTemplateResponse) => (
          <div className="max-sm:min-w-36">
            <p className="font-medium">{row.name}</p>
            {row.description && (
              <p title={row.description} className="text-xs text-muted-foreground max-w-[200px] break-words sm:truncate">{row.description}</p>
            )}
          </div>
        ),
        sortable: true,
      },
      {
        id: 'vlan_id',
        header: t('GatewayPage.templateColumns.vlanId'),
        cell: (row: VLANTemplateResponse) => <span className="font-mono">{row.vlan_id}</span>,
        sortable: true,
      },
      {
        id: 'subnet_template',
        header: t('GatewayPage.templateColumns.subnetTemplate'),
        cell: (row: VLANTemplateResponse) => <span className="font-mono text-sm">{row.subnet_template}</span>,
      },
      {
        id: 'purpose',
        header: t('GatewayPage.templateColumns.purpose'),
        accessorFn: (row: VLANTemplateResponse) => enumLabel(t, 'purpose', row.purpose),
        sortable: false,
        cell: (row: VLANTemplateResponse) => (
          <Badge variant="outline" className={purposeBadge(row.purpose)}>
            {enumLabel(t, 'purpose', row.purpose)}
          </Badge>
        ),
      },
      {
        id: 'dhcp_enabled',
        header: t('GatewayPage.templateColumns.dhcp'),
        cell: (row: VLANTemplateResponse) =>
          row.dhcp_enabled ? (
            <Badge variant="outline" className="bg-success/10 text-success">{t('GatewayPage.common.on')}</Badge>
          ) : (
            <Badge variant="outline" className="bg-muted text-muted-foreground">{t('GatewayPage.common.off')}</Badge>
          ),
      },
      {
        id: 'actions',
        header: '',
        cell: (row: VLANTemplateResponse) => (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button aria-label={t('GatewayPage.common.actionsFor', { name: row.name })} title={t('common:moreActions')} variant="ghost" size="icon" className="h-8 w-8">
                <MoreHorizontal className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem disabled={!mayManage} onClick={() => setApplyingTemplate(row)}>
                <ArrowDownToLine className="h-4 w-4 mr-2" />
                {t('GatewayPage.templateActions.apply')}
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                disabled={!mayManage}
                className="text-destructive"
                onClick={async () => {
                  const ok = await confirm({
                    title: t('GatewayPage.templateActions.deleteTitle', { name: row.name }),
                    description: t('GatewayPage.templateActions.deleteBody'),
                    items: [row.name],
                    confirmLabel: t('GatewayPage.templateActions.deleteAction'),
                    destructive: true,
                  });
                  if (ok) {
                    deleteTemplateMutation.mutate(row.id);
                  }
                }}
              >
                <Trash2 className="h-4 w-4 mr-2" />
                {t('GatewayPage.templateActions.delete')}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        ),
      },
    ],
    [t, confirm, deleteTemplateMutation, mayManage],
  );

  function renderTemplates() {
    return (
      <div className="space-y-4">
        <div className="flex items-center justify-end">
          <Button disabled={!mayManage} onClick={() => setShowCreateTemplate(true)}>
            <Plus className="h-4 w-4 mr-2" />
            {t('GatewayPage.templates.createTemplate')}
          </Button>
        </div>

        <CutNote shown={templates.length} total={templatesRes?.data?.total} items={t('GatewayPage.itemNames.templates')} />
        <DataTable
          itemName={t('GatewayPage.itemNames.templates')}
          columns={templateColumns}
          data={templates}
          isLoading={templatesLoading}
          error={templatesLoadError}
          onRetry={() => void refetchTemplates()}

        />
      </div>
    );
  }

  // =====================================================================
  // Render: Imported Firewall Rules (read-only)
  // =====================================================================

  const fwRuleColumns: DataTableColumn<ImportedFirewallRuleResponse>[] = useMemo(
    () => [
      {
        id: 'rule_index',
        header: t('GatewayPage.fwRuleColumns.index'),
        cell: (row: ImportedFirewallRuleResponse) => <span className="font-mono text-xs">{row.rule_index}</span>,
        sortable: true,
      },
      {
        id: 'name',
        header: t('GatewayPage.fwRuleColumns.name'),
        cell: (row: ImportedFirewallRuleResponse) => (
          <div className="max-sm:min-w-36">
            <p className="font-medium text-sm">{row.name}</p>
            {row.description && (
              <p title={row.description} className="text-xs text-muted-foreground max-w-[180px] break-words sm:truncate">{row.description}</p>
            )}
          </div>
        ),
      },
      {
        id: 'direction',
        header: t('GatewayPage.fwRuleColumns.dir'),
        accessorFn: (row: ImportedFirewallRuleResponse) => enumLabel(t, 'direction', row.direction),
        sortable: false,
        cell: (row: ImportedFirewallRuleResponse) => <Badge variant="outline" className="text-xs">{enumLabel(t, 'direction', row.direction)}</Badge>,
      },
      {
        id: 'action',
        header: t('GatewayPage.fwRuleColumns.action'),
        accessorFn: (row: ImportedFirewallRuleResponse) => enumLabel(t, 'ruleAction', row.action),
        sortable: false,
        cell: (row: ImportedFirewallRuleResponse) => {
          const color = { allow: 'bg-success/10 text-success', deny: 'bg-destructive/10 text-destructive', other: 'bg-muted text-muted-foreground' }[ruleVerdict(row.action)];
          return <Badge variant="outline" className={cn('text-xs', color)}>{enumLabel(t, 'ruleAction', row.action)}</Badge>;
        },
      },
      {
        id: 'protocol',
        header: t('GatewayPage.fwRuleColumns.proto'),
        cell: (row: ImportedFirewallRuleResponse) => <span className="font-mono text-xs uppercase">{row.protocol}</span>,
      },
      {
        id: 'is_enabled',
        header: t('GatewayPage.fwRuleColumns.enabled'),
        cell: (row: ImportedFirewallRuleResponse) => <EnabledIcon on={row.is_enabled} />,
      },
      {
        id: 'hit_count',
        header: t('GatewayPage.fwRuleColumns.hits'),
        cell: (row: ImportedFirewallRuleResponse) => <span className="font-mono text-xs">{(row.hit_count ?? 0).toLocaleString(formatLocale())}</span>,
        sortable: true,
      },
      {
        id: 'last_synced_at',
        header: t('GatewayPage.fwRuleColumns.synced'),
        cell: (row: ImportedFirewallRuleResponse) => <span className="text-xs text-muted-foreground">{relativeTimeOrNever(row.last_synced_at)}</span>,
      },
    ],
    [t],
  );

  function renderFirewallRules() {
    return (
      <div className="space-y-4">
        {allGatewaysNote(fwRules)}
        <CutNote shown={fwRules.length} total={fwRulesRes?.data?.total} items={t('GatewayPage.itemNames.firewallRules')} />
        <DataTable
          itemName={t('GatewayPage.itemNames.firewallRules')}
          columns={withGateway(fwRuleColumns, fwRules)}
          data={fwRules}
          isLoading={fwRulesLoading}
          error={fwRulesLoadError}
          onRetry={() => void refetchFwRules()}
        />
      </div>
    );
  }

  // =====================================================================
  // Render: Imported NAT Rules (read-only)
  // =====================================================================

  const natColumns: DataTableColumn<ImportedNATRuleResponse>[] = useMemo(
    () => [
      {
        id: 'name',
        header: t('GatewayPage.natColumns.name'),
        cell: (row: ImportedNATRuleResponse) => <span className="font-medium text-sm">{row.name}</span>,
      },
      {
        id: 'nat_type',
        header: t('GatewayPage.natColumns.type'),
        accessorFn: (row: ImportedNATRuleResponse) => enumLabel(t, 'natType', row.nat_type),
        sortable: false,
        cell: (row: ImportedNATRuleResponse) => <Badge variant="outline" className="text-xs">{enumLabel(t, 'natType', row.nat_type)}</Badge>,
      },
      {
        id: 'is_enabled',
        header: t('GatewayPage.natColumns.enabled'),
        cell: (row: ImportedNATRuleResponse) => <EnabledIcon on={row.is_enabled} />,
      },
      {
        id: 'last_synced_at',
        header: t('GatewayPage.natColumns.synced'),
        cell: (row: ImportedNATRuleResponse) => <span className="text-xs text-muted-foreground">{relativeTimeOrNever(row.last_synced_at)}</span>,
      },
    ],
    [t],
  );

  function renderNAT() {
    return (
      <div className="space-y-4">
        {allGatewaysNote(natRules)}
        <CutNote shown={natRules.length} total={natRes?.data?.total} items={t('GatewayPage.itemNames.natRules')} />
        <DataTable
          itemName={t('GatewayPage.itemNames.natRules')}
          columns={withGateway(natColumns, natRules)}
          data={natRules}
          isLoading={natLoading}
          error={natLoadError}
          onRetry={() => void refetchNat()}
        />
      </div>
    );
  }

  // =====================================================================
  // Render: Imported VPN Tunnels (read-only)
  // =====================================================================

  const vpnColumns: DataTableColumn<ImportedVPNTunnelResponse>[] = useMemo(
    () => [
      {
        id: 'name',
        header: t('GatewayPage.vpnColumns.name'),
        cell: (row: ImportedVPNTunnelResponse) => <span className="font-medium text-sm">{row.name}</span>,
      },
      {
        id: 'vpn_type',
        header: t('GatewayPage.vpnColumns.type'),
        cell: (row: ImportedVPNTunnelResponse) => <Badge variant="outline" className="text-xs">{vpnTypeLabel(row.vpn_type)}</Badge>,
      },
      {
        id: 'status',
        header: t('GatewayPage.vpnColumns.status'),
        cell: (row: ImportedVPNTunnelResponse) => {
          const up = row.status === 'up' || row.status === 'connected';
          // Any other word ("unknown") is a state the sync could not read, not a tunnel that is down.
          if (!up && row.status !== 'down' && row.status !== 'disconnected') return <span className="text-muted-foreground">-</span>;
          return (
            <Badge variant="outline" className={cn(up ? 'bg-success/10 text-success' : 'bg-destructive/10 text-destructive')}>
              {up ? t('GatewayPage.common.up') : t('GatewayPage.common.down')}
            </Badge>
          );
        },
      },
      {
        id: 'last_synced_at',
        header: t('GatewayPage.vpnColumns.synced'),
        cell: (row: ImportedVPNTunnelResponse) => <span className="text-xs text-muted-foreground">{relativeTimeOrNever(row.last_synced_at)}</span>,
      },
    ],
    [t],
  );

  function renderVPN() {
    return (
      <div className="space-y-4">
        {allGatewaysNote(vpnTunnels)}
        <CutNote shown={vpnTunnels.length} total={vpnRes?.data?.total} items={t('GatewayPage.itemNames.vpnTunnels')} />
        <DataTable
          itemName={t('GatewayPage.itemNames.vpnTunnels')}
          columns={withGateway(vpnColumns, vpnTunnels)}
          data={vpnTunnels}
          isLoading={vpnLoading}
          error={vpnLoadError}
          onRetry={() => void refetchVpn()}
        />
      </div>
    );
  }

  // =====================================================================
  // Render: Imported Interfaces (read-only)
  // =====================================================================

  const ifaceColumns: DataTableColumn<ImportedInterfaceResponse>[] = useMemo(
    () => [
      {
        id: 'name',
        header: t('GatewayPage.ifaceColumns.name'),
        cell: (row: ImportedInterfaceResponse) => (
          <div className="max-sm:min-w-36">
            <p className="font-mono text-sm">{row.name}</p>
            {row.description && (
              <p title={row.description} className="text-xs text-muted-foreground max-w-[160px] break-words sm:truncate">{row.description}</p>
            )}
          </div>
        ),
      },
      {
        id: 'if_type',
        header: t('GatewayPage.ifaceColumns.type'),
        cell: (row: ImportedInterfaceResponse) => <span className="text-xs">{row.if_type ?? '-'}</span>,
      },
      {
        id: 'ipv4_address',
        header: t('GatewayPage.ifaceColumns.ipv4'),
        cell: (row: ImportedInterfaceResponse) => (
          <span className="font-mono text-xs">{row.ipv4_address ?? '-'}</span>
        ),
      },
      {
        id: 'vlan_tag',
        header: t('GatewayPage.ifaceColumns.vlan'),
        cell: (row: ImportedInterfaceResponse) =>
          row.vlan_tag ? <span className="font-mono">{row.vlan_tag}</span> : <span className="text-muted-foreground">-</span>,
      },
      {
        id: 'is_up',
        header: t('GatewayPage.ifaceColumns.status'),
        cell: (row: ImportedInterfaceResponse) => {
          // `is_up` is false for a link that is down and for one the gateway said nothing about; `status` tells them apart.
          const status = row.status ?? (row.is_up ? 'up' : 'down');
          if (status !== 'up' && status !== 'down') return <span className="text-muted-foreground">-</span>;
          return status === 'up' ? (
            <Badge variant="outline" className="bg-success/10 text-success">{t('GatewayPage.common.up')}</Badge>
          ) : (
            <Badge variant="outline" className="bg-destructive/10 text-destructive">{t('GatewayPage.common.down')}</Badge>
          );
        },
      },
      {
        id: 'mac_address',
        header: t('GatewayPage.ifaceColumns.mac'),
        cell: (row: ImportedInterfaceResponse) => <span className="font-mono text-xs">{row.mac_address ?? '-'}</span>,
      },
    ],
    [t],
  );

  function renderInterfaces() {
    return (
      <div className="space-y-4">
        {allGatewaysNote(interfaces)}
        <CutNote shown={interfaces.length} total={ifacesRes?.data?.total} items={t('GatewayPage.itemNames.interfaces')} />
        <DataTable
          itemName={t('GatewayPage.itemNames.interfaces')}
          columns={withGateway(ifaceColumns, interfaces)}
          data={interfaces}
          isLoading={ifacesLoading}
          error={ifacesLoadError}
          onRetry={() => void refetchIfaces()}
        />
      </div>
    );
  }

  // =====================================================================
  // Render: Imported DHCP Leases (read-only)
  // =====================================================================

  const dhcpColumns: DataTableColumn<ImportedDHCPLeaseResponse>[] = useMemo(
    () => [
      {
        id: 'ip_address',
        header: t('GatewayPage.dhcpColumns.ipAddress'),
        cell: (row: ImportedDHCPLeaseResponse) => <span className="font-mono text-sm">{row.ip_address}</span>,
        sortable: true,
      },
      {
        id: 'mac_address',
        header: t('GatewayPage.dhcpColumns.macAddress'),
        cell: (row: ImportedDHCPLeaseResponse) => <span className="font-mono text-xs">{row.mac_address}</span>,
      },
      {
        id: 'hostname',
        header: t('GatewayPage.dhcpColumns.hostname'),
        cell: (row: ImportedDHCPLeaseResponse) => <span className="text-sm">{row.hostname ?? '-'}</span>,
      },
      gatewayColumn,
      {
        id: 'interface',
        header: t('GatewayPage.dhcpColumns.interface'),
        cell: (row: ImportedDHCPLeaseResponse) => <span className="font-mono text-xs">{row.interface ?? '-'}</span>,
      },
      {
        id: 'status',
        header: t('GatewayPage.dhcpColumns.status'),
        accessorFn: (row: ImportedDHCPLeaseResponse) => enumLabel(t, 'leaseStatus', row.status),
        sortable: false,
        cell: (row: ImportedDHCPLeaseResponse) =>
          row.status ? (
            <Badge variant="outline" className="text-xs">{enumLabel(t, 'leaseStatus', row.status)}</Badge>
          ) : (
            <span className="text-muted-foreground">-</span>
          ),
      },
    ],
    [t, gatewayColumn],
  );

  function renderDHCP() {
    return (
      <div className="space-y-4">
        <CutNote shown={dhcpLeases.length} total={dhcpRes?.data?.total} items={t('GatewayPage.itemNames.dhcpLeases')} />
        <DataTable
          itemName={t('GatewayPage.itemNames.dhcpLeases')}
          columns={dhcpColumns}
          data={dhcpLeases}
          isLoading={dhcpLoading}
          error={dhcpLoadError}
          onRetry={() => void refetchDhcp()}
        />
      </div>
    );
  }

  function renderReconciliation() {
    if (!siteParam) {
      return (
        <Card>
          <CardContent noOffset className="p-8 text-center text-muted-foreground">
            <RefreshCw className="h-8 w-8 mx-auto mb-3 opacity-50" />
            <p className="font-medium">{t('GatewayPage.reconciliation.selectSiteTitle')}</p>
            <p className="text-sm mt-1">{t('GatewayPage.reconciliation.selectSiteDescription')}</p>
          </CardContent>
        </Card>
      );
    }

    if (alignmentLoading) {
      return (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
            {Array.from({ length: 5 }).map((_, i) => (
              <Skeleton key={i} className="h-24 rounded-xl" />
            ))}
          </div>
          <Skeleton className="h-[280px] rounded-xl" />
        </div>
      );
    }

    // No role map (404): there is no brain to import from and no limb to send to. The wizard makes the role map.
    if (!alignment && isNotFoundError(alignmentLoadError) && /role map/i.test(getApiErrorMessage(alignmentLoadError))) {
      return (
        <Card>
          <CardContent noOffset className="p-8 text-center text-muted-foreground">
            <RefreshCw className="h-8 w-8 mx-auto mb-3 opacity-50" />
            <p className="font-medium text-foreground">{t('GatewayPage.reconciliation.noRoleMapTitle')}</p>
            <p className="text-sm mt-1">{t('GatewayPage.reconciliation.noRoleMapDescription')}</p>
            <Button variant="outline" size="sm" className="mt-4" asChild>
              <Link to="/firewall/orchestration/import">
                <Upload className="h-4 w-4 mr-2" />
                {t('GatewayPage.dashboard.quickActions.importWizard')}
              </Link>
            </Button>
          </CardContent>
        </Card>
      );
    }

    // The score only means something when a device was compared: a device that could not be read, and a site without
    // VLANs, are answered with 100.
    const compared = alignment ? alignment.aligned + alignment.missing + alignment.modified + alignment.extra : 0;
    const unread = alignment?.errored ?? 0;
    const score = compared > 0 ? alignment?.score ?? null : null;
    const scoreColor = score === null ? 'text-muted-foreground'
      : score >= 90 ? 'text-success' : score >= 60 ? 'text-warning' : 'text-destructive';

    return (
      <div className="space-y-6">
        {/* Actions Bar */}
        <div className="flex flex-wrap items-center gap-3">
          <button
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-primary text-primary-foreground hover:bg-primary/90 text-sm font-medium disabled:opacity-50"
            onClick={() => importFromBrainMutation.mutate({ siteId: siteParam, dryRun: false })}
            disabled={!mayImport || importFromBrainMutation.isPending}
          >
            {importFromBrainMutation.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Upload className="h-4 w-4" />}
            {t('GatewayPage.reconciliation.importFromBrain')}
          </button>
          <button
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-secondary text-secondary-foreground hover:bg-secondary/80 text-sm font-medium disabled:opacity-50"
            onClick={() => distributeToLimbsMutation.mutate({ siteId: siteParam })}
            disabled={!mayDistribute || distributeToLimbsMutation.isPending}
          >
            {distributeToLimbsMutation.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <ArrowDownToLine className="h-4 w-4" />}
            {t('GatewayPage.reconciliation.distributeToLimbs')}
          </button>
          <button
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md border hover:bg-accent text-sm font-medium"
            onClick={() => refetchAlignment()}
          >
            <RefreshCw className="h-4 w-4" />
            {t('GatewayPage.reconciliation.refresh')}
          </button>
        </div>

        {!alignment && <ErrorState variant="card" error={alignmentLoadError} onRetry={() => void refetchAlignment()} />}

        {/* Score Card */}
        {alignment && (
          <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-4">
            <Card>
              <CardContent noOffset className="p-4 text-center">
                <p className="text-sm text-muted-foreground">{t('GatewayPage.reconciliation.alignmentScore')}</p>
                <p className={`text-3xl font-bold ${scoreColor}`}>{score === null ? '-' : formatPercent(score)}</p>
              </CardContent>
            </Card>
            {([
              ['totalVlans', alignment.total_vlans, ''],
              ['aligned', alignment.aligned, 'text-success'],
              ['missing', alignment.missing, 'text-destructive'],
              ['modified', alignment.modified, 'text-warning'],
              ['extra', alignment.extra, 'text-warning'],
              ['unread', unread, 'text-destructive'],
            ] as const).map(([key, value, color]) => (
              <Card key={key}>
                <CardContent noOffset className="p-4 text-center">
                  <p className="text-sm text-muted-foreground">{t(`GatewayPage.reconciliation.${key}`)}</p>
                  <p className={cn('text-2xl font-semibold', value > 0 ? color : 'text-muted-foreground')}>{value}</p>
                </CardContent>
              </Card>
            ))}
          </div>
        )}

        {alignment && (unread > 0 || compared === 0) && (
          <p role="note" className="text-sm text-muted-foreground">
            {unread > 0
              ? t('GatewayPage.reconciliation.unreadNote', { count: unread })
              : t('GatewayPage.reconciliation.nothingComparedNote')}
          </p>
        )}

        {/* Alignment Detail Table */}
        {alignment?.items && alignment.items.length > 0 && (
          <Card>
            <CardContent className="p-0 overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b bg-muted/50">
                    <th className="text-left p-3 font-medium">{t('GatewayPage.alignmentTable.vlan')}</th>
                    <th className="text-left p-3 font-medium">{t('GatewayPage.alignmentTable.name')}</th>
                    <th className="text-left p-3 font-medium">{t('GatewayPage.alignmentTable.device')}</th>
                    <th className="text-left p-3 font-medium">{t('GatewayPage.alignmentTable.role')}</th>
                    <th className="text-left p-3 font-medium">{t('GatewayPage.alignmentTable.status')}</th>
                  </tr>
                </thead>
                <tbody>
                  {alignment.items.map((item, idx) => (
                    <tr key={idx} className="border-b last:border-0 hover:bg-muted/30">
                      {/* A device that could not be read is one row with VLAN 0: it is about the device, not a VLAN. */}
                      <td className="p-3 font-mono">{item.status === 'error' ? '-' : item.vlan_id}</td>
                      <td className="p-3">{item.vlan_name || '-'}</td>
                      <td className="p-3" title={item.device_id ?? undefined}>
                        {!item.device_id ? '-' : alignedDevice(item.device_id) ?? <span className="font-mono text-xs">{item.device_id.slice(0, 8)}…</span>}
                      </td>
                      <td className="p-3">
                        <span className={`text-xs px-2 py-0.5 rounded-full ${
                          item.device_role === 'brain'
                            ? 'bg-purple-500/10 text-purple-700 dark:text-purple-400'
                            : 'bg-info/10 text-info'
                        }`}>
                          {enumLabel(t, 'alignmentRole', item.device_role)}
                        </span>
                      </td>
                      <td className="p-3">
                        {item.status === 'aligned' && <CheckCircle className="h-4 w-4 text-success inline" />}
                        {item.status === 'missing' && <XCircle className="h-4 w-4 text-destructive inline" />}
                        {(item.status === 'extra' || item.status === 'modified') && <AlertTriangle className="h-4 w-4 text-warning inline" />}
                        {item.status === 'error' && <XCircle className="h-4 w-4 text-muted-foreground inline" />}
                        <span className="ml-1.5">{enumLabel(t, 'alignmentStatus', item.status)}</span>
                        {item.status === 'error' && typeof item.details?.message === 'string' && item.details.message && (
                          <p className="text-xs text-muted-foreground break-words max-w-md">{item.details.message}</p>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </CardContent>
          </Card>
        )}

        {alignment?.errors && alignment.errors.length > 0 && (
          <Card className="border-destructive">
            <CardContent noOffset className="p-4 space-y-1">
              {alignment.errors.map((err: string, i: number) => (
                <p key={i} className="text-sm text-destructive">{err}</p>
              ))}
            </CardContent>
          </Card>
        )}
      </div>
    );
  }

  // =====================================================================
  // Page Layout
  // =====================================================================

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Router}
        title={t('GatewayPage.header.title')}
        subtitle={t('GatewayPage.header.subtitle')}
        actions={<></>}
      />

      <ViewOnlyNote show={viewOnly} />
      <RightsNote show={!viewOnly && !!offOnTab[activeTab]} />

      {hasQueryError && (
        <InlineErrorBanner
          onRetry={() => void queryClient.refetchQueries({ type: 'active', predicate: (query) => query.state.status === 'error' })}
        >
          {t('GatewayPage.error.partialLoad')}
        </InlineErrorBanner>
      )}

      <Tabs value={activeTab} onValueChange={handleTabChange}>
        <TabsList>
          <TabsTrigger value="dashboard" className="gap-1.5">
            <BarChart3 className="h-4 w-4" />
            {t('GatewayPage.tabs.dashboard')}
          </TabsTrigger>
          <TabsTrigger value="vlans" className="gap-1.5">
            <Network className="h-4 w-4" />
            {t('GatewayPage.tabs.vlans')}
            {vlans.length > 0 && (
              <Badge variant="secondary" className="ml-1 h-5 min-w-5 px-1 flex items-center justify-center text-xs">
                {vlansRes?.data?.total ?? vlans.length}
              </Badge>
            )}
          </TabsTrigger>
          <TabsTrigger value="distribution" className="gap-1.5">
            <ArrowRightLeft className="h-4 w-4" />
            {t('GatewayPage.tabs.distribution')}
          </TabsTrigger>
          {mayReadDrift && (
            <TabsTrigger value="drift" className="gap-1.5">
              <AlertTriangle className="h-4 w-4" />
              {t('GatewayPage.tabs.drift')}
              {driftSummary.pending > 0 && (
                <Badge variant="destructive" className="ml-1 h-5 min-w-5 p-0 flex items-center justify-center text-xs">
                  {driftSummary.pending > 99 ? '99+' : driftSummary.pending}
                </Badge>
              )}
            </TabsTrigger>
          )}
          <TabsTrigger value="templates" className="gap-1.5">
            <FileStack className="h-4 w-4" />
            {t('GatewayPage.tabs.templates')}
          </TabsTrigger>
          <TabsTrigger value="firewall-rules" className="gap-1.5">
            <Shield className="h-4 w-4" />
            {t('GatewayPage.tabs.fwRules')}
          </TabsTrigger>
          <TabsTrigger value="nat" className="gap-1.5">
            <Globe className="h-4 w-4" />
            {t('GatewayPage.tabs.nat')}
          </TabsTrigger>
          <TabsTrigger value="vpn" className="gap-1.5">
            <Lock className="h-4 w-4" />
            {t('GatewayPage.tabs.vpn')}
          </TabsTrigger>
          <TabsTrigger value="interfaces" className="gap-1.5">
            <Cable className="h-4 w-4" />
            {t('GatewayPage.tabs.interfaces')}
          </TabsTrigger>
          <TabsTrigger value="dhcp" className="gap-1.5">
            <Server className="h-4 w-4" />
            {t('GatewayPage.tabs.dhcpLeases')}
          </TabsTrigger>
          <TabsTrigger value="reconciliation" className="gap-1.5">
            <RefreshCw className="h-4 w-4" />
            {t('GatewayPage.tabs.reconciliation')}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="dashboard" className="mt-6">{renderDashboard()}</TabsContent>
        <TabsContent value="vlans" className="mt-6">{renderVlans()}</TabsContent>
        <TabsContent value="distribution" className="mt-6">{renderDistribution()}</TabsContent>
        <TabsContent value="drift" className="mt-6">{renderDrift()}</TabsContent>
        <TabsContent value="templates" className="mt-6">{renderTemplates()}</TabsContent>
        <TabsContent value="firewall-rules" className="mt-6">{renderFirewallRules()}</TabsContent>
        <TabsContent value="nat" className="mt-6">{renderNAT()}</TabsContent>
        <TabsContent value="vpn" className="mt-6">{renderVPN()}</TabsContent>
        <TabsContent value="interfaces" className="mt-6">{renderInterfaces()}</TabsContent>
        <TabsContent value="dhcp" className="mt-6">{renderDHCP()}</TabsContent>
        <TabsContent value="reconciliation" className="mt-6">{renderReconciliation()}</TabsContent>
      </Tabs>

      {/* ─── Create VLAN Dialog ──────────────────────────────── */}
      <CreateVlanDialog
        open={showCreateVlan}
        onOpenChange={setShowCreateVlan}
        onSubmit={(data) => createVlanMutation.mutateAsync(data)}
        sites={writableSites}
      />

      {/* ─── Edit VLAN Dialog ────────────────────────────────── */}
      {editingVlan && (
        <CreateVlanDialog
          key={editingVlan.id}
          open
          onOpenChange={(v) => { if (!v) setEditingVlan(null); }}
          vlan={editingVlan}
          onSubmit={(data) => createVlanMutation.mutateAsync(data)}
          onUpdate={(data) => Object.keys(data).length > 0
            ? updateVlanMutation.mutateAsync({ id: editingVlan.id, data })
            : setEditingVlan(null)}
          sites={sites}
        />
      )}

      {/* ─── Create Template Dialog ──────────────────────────── */}
      <CreateTemplateDialog
        open={showCreateTemplate}
        onOpenChange={setShowCreateTemplate}
        onSubmit={(data) => createTemplateMutation.mutateAsync(data)}
      />

      {/* ─── Apply Template to Site Dialog ───────────────────── */}
      {applyingTemplate && (
        <ApplyTemplateDialog
          open={!!applyingTemplate}
          onOpenChange={(v) => { if (!v) setApplyingTemplate(null); }}
          template={applyingTemplate}
          sites={writableSites}
          onSubmit={(siteId, range) =>
            applyTemplateMutation.mutateAsync({ template: applyingTemplate, siteId, range })}
        />
      )}
    </div>
  );
}

// =============================================================================
// Create and Edit VLAN Dialog
// =============================================================================

type DhcpRange = { dhcp_range_start: string; dhcp_range_end: string };

/** An address, or an address and its prefix length. `addressOk` lets a name through, for firewall aliases; the VLAN
 *  update route stores these three as they come, so a word would only fail at the next distribution. */
const plainAddress = (v: string, prefix: boolean) =>
  addressOk(v) && v.toLowerCase() !== 'any' && (prefix ? /^[0-9a-f.:]*[.:][0-9a-f.:]*\/\d+$/i : /^[0-9a-f.:]*[.:][0-9a-f.:]*$/i).test(v);

const createVlanSchema = z.object({
  site_id: z.string().min(1, 'Site is required'),
  vlan_id: z.coerce.number().int().min(1, 'VLAN ID must be 1-4094').max(4094, 'VLAN ID must be 1-4094'),
  name: z.string().trim().min(1, 'Name is required').max(64),
  subnet: z.string().trim().min(1, 'Subnet is required').refine((v) => plainAddress(v, true), 'Not a valid IP address or network.'),
  gateway_ip: z.string().trim().min(1, 'Gateway IP is required').refine((v) => plainAddress(v, false), 'Not a valid IP address or network.'),
  purpose: z.string(),
  dhcp_enabled: z.boolean(),
  dhcp_range_start: z.string().trim(),
  dhcp_range_end: z.string().trim(),
  range_needed: z.boolean(),
  distribute: z.boolean(),
}).superRefine((values, ctx) => {
  // A VLAN with DHCP on and no range is made on the brain and then fails its DHCP step. With DHCP off the fields are
  // hidden, so nothing about them may stop the form.
  if (!values.dhcp_enabled) return;
  for (const path of ['dhcp_range_start', 'dhcp_range_end'] as const) {
    // A VLAN that came without a range (from a template, or read from a gateway) may be saved without one: an OpenWrt
    // gateway needs none. `range_needed` is false only then, and only while both fields are empty.
    if (!values[path]) {
      if (values.range_needed || values.dhcp_range_start || values.dhcp_range_end) {
        ctx.addIssue({ code: 'custom', path: [path], message: 'Required' });
      }
    } else if (!plainAddress(values[path], false)) ctx.addIssue({ code: 'custom', path: [path], message: 'Not a valid IP address or network.' });
  }
});
type CreateVlanFormValues = z.infer<typeof createVlanSchema>;

/** What an edit changed. The route keeps a field that is left out, and cannot clear one. */
function vlanChanges(vlan: CanonicalVLANResponse, values: CreateVlanFormValues): CanonicalVLANUpdate {
  const changed: CanonicalVLANUpdate = {};
  for (const key of ['name', 'subnet', 'gateway_ip', 'purpose'] as const) {
    if (values[key] !== vlan[key]) changed[key] = values[key];
  }
  if (values.dhcp_enabled !== vlan.dhcp_enabled) changed.dhcp_enabled = values.dhcp_enabled;
  if (values.dhcp_enabled) {
    for (const key of ['dhcp_range_start', 'dhcp_range_end'] as const) {
      if (values[key] && values[key] !== (vlan[key] ?? '')) changed[key] = values[key];
    }
  }
  return changed;
}

function CreateVlanDialog({
  open,
  onOpenChange,
  onSubmit,
  vlan,
  onUpdate,
  sites,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  onSubmit: (data: CanonicalVLANCreate) => Promise<unknown> | unknown;
  /** Edit this VLAN; without it the dialog makes a new one. Its site and tag cannot be changed. */
  vlan?: CanonicalVLANResponse;
  onUpdate?: (data: CanonicalVLANUpdate) => Promise<unknown> | unknown;
  isSubmitting?: boolean; // accepted for backward-compat; FormDialog handles its own state
  sites: Site[];
}) {
  const { t } = useTranslation('gateway');
  // Start on the site picked in the header (All Sites leaves it to the user).
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  return (
    <FormDialog<CreateVlanFormValues>
      open={open}
      onOpenChange={onOpenChange}
      title={vlan ? t('GatewayPage.createVlanDialog.editTitle', { vlanId: vlan.vlan_id, name: vlan.name }) : t('GatewayPage.createVlanDialog.title')}
      description={vlan ? t('GatewayPage.createVlanDialog.editDescription') : t('GatewayPage.createVlanDialog.description')}
      schema={createVlanSchema}
      defaultValues={{
        site_id: vlan?.site_id ?? selectedSiteId ?? '',
        vlan_id: vlan?.vlan_id ?? NO_VLAN_ID,
        name: vlan?.name ?? '',
        subnet: vlan?.subnet ?? '',
        gateway_ip: vlan?.gateway_ip ?? '',
        purpose: vlan?.purpose ?? 'general',
        dhcp_enabled: vlan?.dhcp_enabled ?? true,
        dhcp_range_start: vlan?.dhcp_range_start ?? '',
        dhcp_range_end: vlan?.dhcp_range_end ?? '',
        range_needed: !vlan || !vlan.dhcp_enabled || !!vlan.dhcp_range_start || !!vlan.dhcp_range_end,
        distribute: true,
      }}
      submitLabel={vlan ? undefined : t('GatewayPage.createVlanDialog.submitLabel')}
      contentClassName="max-w-lg"
      onSubmit={async (all) => {
        if (vlan) {
          await onUpdate?.(vlanChanges(vlan, all));
          return;
        }
        const { range_needed: _needed, ...values } = all;
        // The API refuses an empty string for the range: with DHCP off there is none to send.
        await onSubmit({
          ...values,
          dhcp_range_start: values.dhcp_enabled ? values.dhcp_range_start : null,
          dhcp_range_end: values.dhcp_enabled ? values.dhcp_range_end : null,
        } as CanonicalVLANCreate);
      }}
    >
      {(form) => {
        const dhcpEnabled = form.watch('dhcp_enabled');
        return (
          <>
            <div className="grid grid-cols-2 gap-4">
              <FormField
                control={form.control}
                name="site_id"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('GatewayPage.createVlanDialog.site')}</FormLabel>
                    <Select value={field.value} onValueChange={field.onChange} disabled={!!vlan}>
                      <FormControl>
                        <SelectTrigger><SelectValue placeholder={t('GatewayPage.createVlanDialog.selectSite')} /></SelectTrigger>
                      </FormControl>
                      <SelectContent>
                        {sites.map((s) => (
                          <SelectItem key={s.id} value={s.id}>{s.name}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <FormField
                control={form.control}
                name="vlan_id"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('GatewayPage.createVlanDialog.vlanId')}</FormLabel>
                    <FormControl>
                      <Input type="number" min={1} max={4094} placeholder={t('GatewayPage.createVlanDialog.vlanIdPlaceholder')} {...field} disabled={!!vlan} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
            </div>
            {vlan && <p className="text-xs text-muted-foreground">{t('GatewayPage.createVlanDialog.editFixed')}</p>}

            <FormField
              control={form.control}
              name="name"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('GatewayPage.createVlanDialog.name')}</FormLabel>
                  <FormControl>
                    <Input placeholder={t('GatewayPage.createVlanDialog.namePlaceholder')} {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />

            <div className="grid grid-cols-2 gap-x-4">
              <FormField
                control={form.control}
                name="subnet"
                render={({ field }) => (
                  <FormItem className="field-cell gap-y-2 space-y-0">
                    <FormLabel>{t('GatewayPage.createVlanDialog.subnet')}</FormLabel>
                    <FormControl>
                      <Input placeholder={t('GatewayPage.createVlanDialog.subnetPlaceholder')} {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <FormField
                control={form.control}
                name="gateway_ip"
                render={({ field }) => (
                  <FormItem className="field-cell gap-y-2 space-y-0">
                    <FormLabel>{t('GatewayPage.createVlanDialog.gatewayIp')}</FormLabel>
                    <FormControl>
                      <Input placeholder={t('GatewayPage.createVlanDialog.gatewayIpPlaceholder')} {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
            </div>

            <div className="grid grid-cols-2 gap-4">
              <FormField
                control={form.control}
                name="purpose"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('GatewayPage.createVlanDialog.purpose')}</FormLabel>
                    <Select value={field.value} onValueChange={field.onChange}>
                      <FormControl>
                        <SelectTrigger><SelectValue /></SelectTrigger>
                      </FormControl>
                      <SelectContent>
                        {VLAN_PURPOSES.map((p) => (
                          <SelectItem key={p} value={p}>{enumLabel(t, 'purpose', p)}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </FormItem>
                )}
              />
              <FormField
                control={form.control}
                name="dhcp_enabled"
                render={({ field }) => (
                  <FormItem className="flex items-end space-x-2 pb-1 space-y-0">
                    <FormControl>
                      <Checkbox
                        id="dhcp_enabled"
                        checked={field.value}
                        onCheckedChange={(v) => field.onChange(v === true)}
                      />
                    </FormControl>
                    <Label htmlFor="dhcp_enabled">{t('GatewayPage.createVlanDialog.enableDhcp')}</Label>
                  </FormItem>
                )}
              />
            </div>

            {dhcpEnabled && (
              <div className="grid grid-cols-2 gap-4">
                <FormField
                  control={form.control}
                  name="dhcp_range_start"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>{t('GatewayPage.createVlanDialog.dhcpRangeStart')}</FormLabel>
                      <FormControl>
                        <Input placeholder={t('GatewayPage.createVlanDialog.dhcpRangeStartPlaceholder')} {...field} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />
                <FormField
                  control={form.control}
                  name="dhcp_range_end"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>{t('GatewayPage.createVlanDialog.dhcpRangeEnd')}</FormLabel>
                      <FormControl>
                        <Input placeholder={t('GatewayPage.createVlanDialog.dhcpRangeEndPlaceholder')} {...field} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />
              </div>
            )}
          </>
        );
      }}
    </FormDialog>
  );
}

// =============================================================================
// Create Template Dialog
// =============================================================================

const createTemplateSchema = z.object({
  name: z.string().trim().min(1, 'Name is required'),
  description: z.string(),
  vlan_id: z.coerce.number().int().min(1, 'VLAN ID must be 1-4094').max(4094, 'VLAN ID must be 1-4094'),
  subnet_template: z.string().trim().min(1, 'Subnet is required'),
  purpose: z.string(),
  dhcp_enabled: z.boolean(),
});
type CreateTemplateFormValues = z.infer<typeof createTemplateSchema>;

/** A VLAN ID field nobody has filled in yet: empty, not 0. The schema asks for a number when it is sent. */
const NO_VLAN_ID = '' as unknown as number;

function CreateTemplateDialog({
  open,
  onOpenChange,
  onSubmit,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  onSubmit: (data: VLANTemplateCreate) => Promise<unknown> | unknown;
  isSubmitting?: boolean;
}) {
  const { t } = useTranslation('gateway');
  return (
    <FormDialog<CreateTemplateFormValues>
      open={open}
      onOpenChange={onOpenChange}
      title={t('GatewayPage.createTemplateDialog.title')}
      description={t('GatewayPage.createTemplateDialog.description')}
      schema={createTemplateSchema}
      defaultValues={{
        name: '',
        description: '',
        vlan_id: NO_VLAN_ID,
        subnet_template: '',
        purpose: 'general',
        dhcp_enabled: true,
      }}
      submitLabel={t('GatewayPage.createTemplateDialog.submitLabel')}
      contentClassName="max-w-lg"
      onSubmit={async (values) => {
        await onSubmit(values as VLANTemplateCreate);
      }}
    >
      {(form) => (
        <>
          <FormField
            control={form.control}
            name="name"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('GatewayPage.createTemplateDialog.name')}</FormLabel>
                <FormControl>
                  <Input placeholder={t('GatewayPage.createTemplateDialog.namePlaceholder')} {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="description"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('GatewayPage.createTemplateDialog.descriptionLabel')}</FormLabel>
                <FormControl>
                  <Input placeholder={t('GatewayPage.createTemplateDialog.descriptionPlaceholder')} {...field} />
                </FormControl>
              </FormItem>
            )}
          />
          <div className="grid grid-cols-2 gap-4">
            <FormField
              control={form.control}
              name="vlan_id"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('GatewayPage.createTemplateDialog.vlanId')}</FormLabel>
                  <FormControl>
                    <Input type="number" min={1} max={4094} {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <FormField
              control={form.control}
              name="subnet_template"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('GatewayPage.createTemplateDialog.subnetTemplate')}</FormLabel>
                  <FormControl>
                    <Input placeholder={t('GatewayPage.createTemplateDialog.subnetTemplatePlaceholder')} {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <FormField
              control={form.control}
              name="purpose"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('GatewayPage.createTemplateDialog.purpose')}</FormLabel>
                  <Select value={field.value} onValueChange={field.onChange}>
                    <FormControl>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                    </FormControl>
                    <SelectContent>
                      {VLAN_PURPOSES.map((p) => (
                        <SelectItem key={p} value={p}>{enumLabel(t, 'purpose', p)}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </FormItem>
              )}
            />
            <FormField
              control={form.control}
              name="dhcp_enabled"
              render={({ field }) => (
                <FormItem className="flex items-end space-x-2 pb-1 space-y-0">
                  <FormControl>
                    <Checkbox
                      id="tmpl_dhcp"
                      checked={field.value}
                      onCheckedChange={(v) => field.onChange(v === true)}
                    />
                  </FormControl>
                  <Label htmlFor="tmpl_dhcp">{t('GatewayPage.createTemplateDialog.enableDhcp')}</Label>
                </FormItem>
              )}
            />
          </div>
          {form.watch('dhcp_enabled') && (
            <p className="text-xs text-muted-foreground">{t('GatewayPage.createTemplateDialog.rangeNote')}</p>
          )}
        </>
      )}
    </FormDialog>
  );
}

// =============================================================================
// Apply Template to Site Dialog
// =============================================================================

const applyTemplateSchema = z.object({
  site_id: z.string().min(1, 'Site is required'),
  dhcp_range_start: z.string().trim(),
  dhcp_range_end: z.string().trim(),
}).superRefine((values, ctx) => {
  // Both or neither: the VLAN can be given its range later, and an OpenWrt gateway needs none.
  if (!values.dhcp_range_start && !values.dhcp_range_end) return;
  for (const path of ['dhcp_range_start', 'dhcp_range_end'] as const) {
    if (!values[path]) ctx.addIssue({ code: 'custom', path: [path], message: 'Required' });
    else if (!plainAddress(values[path], false)) ctx.addIssue({ code: 'custom', path: [path], message: 'Not a valid IP address or network.' });
  }
});
type ApplyTemplateFormValues = z.infer<typeof applyTemplateSchema>;

function ApplyTemplateDialog({
  open,
  onOpenChange,
  template,
  sites,
  onSubmit,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  template: VLANTemplateResponse;
  sites: Site[];
  onSubmit: (siteId: string, range?: DhcpRange) => Promise<unknown> | unknown;
}) {
  const { t } = useTranslation('gateway');
  return (
    <FormDialog<ApplyTemplateFormValues>
      open={open}
      onOpenChange={onOpenChange}
      title={`${t('GatewayPage.applyTemplateDialog.title')} · ${template.name}`}
      description={t('GatewayPage.applyTemplateDialog.description', { vlanId: template.vlan_id })}
      schema={applyTemplateSchema}
      defaultValues={{ site_id: '', dhcp_range_start: '', dhcp_range_end: '' }}
      submitLabel={t('GatewayPage.applyTemplateDialog.submitLabel')}
      onSubmit={async ({ site_id, ...range }) => {
        await onSubmit(site_id, template.dhcp_enabled && range.dhcp_range_start ? range : undefined);
      }}
    >
      {(form) => (
        <>
          <FormField
            control={form.control}
            name="site_id"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('GatewayPage.createVlanDialog.site')}</FormLabel>
                <Select value={field.value} onValueChange={field.onChange}>
                  <FormControl>
                    <SelectTrigger><SelectValue placeholder={t('GatewayPage.createVlanDialog.selectSite')} /></SelectTrigger>
                  </FormControl>
                  <SelectContent>
                    {sites.map((s) => (
                      <SelectItem key={s.id} value={s.id}>{s.name}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <FormMessage />
              </FormItem>
            )}
          />
          {template.dhcp_enabled && (
            <div className="space-y-2">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                {([
                  ['dhcp_range_start', 'dhcpRangeStart'],
                  ['dhcp_range_end', 'dhcpRangeEnd'],
                ] as const).map(([name, key]) => (
                  <FormField
                    key={name}
                    control={form.control}
                    name={name}
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>{t(`GatewayPage.createVlanDialog.${key}`)}</FormLabel>
                        <FormControl>
                          <Input placeholder={t(`GatewayPage.createVlanDialog.${key}Placeholder`)} {...field} />
                        </FormControl>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                ))}
              </div>
              <p className="text-xs text-muted-foreground">
                {t('GatewayPage.applyTemplateDialog.rangeHint', { subnet: template.subnet_template })}
              </p>
            </div>
          )}
        </>
      )}
    </FormDialog>
  );
}
