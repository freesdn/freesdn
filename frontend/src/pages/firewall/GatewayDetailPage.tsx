// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Gateway Detail Page
 *
 * Comprehensive enterprise-grade dashboard for a single firewall/router gateway.
 * Tabs: Overview · Firewall Rules · NAT · VPN · Interfaces · DHCP · DNS ·
 *       Aliases · Routing · IDS · Shaper · Services · Backups · System ·
 *       Monitoring · Diagnostics · Logs · Sync Log  (18 tabs)
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { validatedAggregate } from './gateway-tabs/gatewayAggregateRead';
import { connectionReason } from '@/lib/connectionReason';
import { useAwaitedRead } from './gateway-tabs/useAwaitedRead';
import { validatedSystemRead } from './gateway-tabs/gatewaySystemRead';
import { GatewayLiveReadNotice, GatewayReadProblems } from './gateway-tabs/GatewayLiveReadNotice';
import { type MouseEvent, useState, useCallback, useEffect, useMemo } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Server,
  ArrowLeft,
  RefreshCw,
  Wifi,
  WifiOff,
  AlertCircle,
  Clock,
  Settings,
  Zap,
  Loader2,
  Power,
} from 'lucide-react';
import { useMayExportConfig, useMayWrite, usePageSite, ViewOnlyNote } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { type DataTableColumn } from '@/components/ui/data-table';
import { Skeleton } from '@/components/ui/skeleton';
import { PageHeader } from '@/components/layout';
import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogCancel,
  AlertDialogAction,
} from '@/components/ui/alert-dialog';
import { useToast } from '@/hooks/use-toast';
import { useAskedRequest } from '@/hooks/useAskedRequest';
import { useGatewayConfigDownload } from '@/hooks/use-gateway-config-download';
import { gatewayOnline } from '@/lib/gatewayOnline';
import {
  gatewayApi,
  throwIfSyncFailed,
  type GatewayConnection,
  type GatewayWriteResponse,
  type Site,
} from '@/lib/api';
import { parseGatewayBackupInventory, type GatewayBackupMetadata } from '@/lib/gateway-backup-inventory';
import {
  DeleteResourceDialog,
  FirewallRuleFormDialog,
  DNSOverrideFormDialog,
  DNSDomainOverrideFormDialog,
  DHCPStaticMappingFormDialog,
  PortForwardFormDialog,
  SourceNATFormDialog,
  AliasFormDialog,
  WireGuardServerFormDialog,
  WireGuardPeerFormDialog,
  OpenVPNInstanceFormDialog,
  StaticRouteFormDialog,
  ShaperPipeFormDialog,
  ShaperQueueFormDialog,
  ShaperRuleFormDialog,
  IDSSettingsFormDialog,
} from './GatewayResourceDialogs';
import { GatewayAliasesTab } from './gateway-tabs/GatewayAliasesTab';
import { GatewayBackupsTab } from './gateway-tabs/GatewayBackupsTab';
import { GatewayDhcpTab } from './gateway-tabs/GatewayDhcpTab';
import { GatewayDiagnosticsTab } from './gateway-tabs/GatewayDiagnosticsTab';
import { GatewayDnsTab } from './gateway-tabs/GatewayDnsTab';
import { GatewayIdsTab, type IdsAction } from './gateway-tabs/GatewayIdsTab';
import { GatewayInterfacesTab } from './gateway-tabs/GatewayInterfacesTab';
import { GatewayLogsTab } from './gateway-tabs/GatewayLogsTab';
import { parseGatewayLogInventory, type GatewayLogEntry } from '@/lib/gateway-log-inventory';
import { GatewayMonitoringTab } from './gateway-tabs/GatewayMonitoringTab';
import { GatewayNatTab } from './gateway-tabs/GatewayNatTab';
import { GatewayOverviewTab } from './gateway-tabs/GatewayOverviewTab';
import { GatewayServicesTab } from './gateway-tabs/GatewayServicesTab';
import { GatewaySystemTab } from './gateway-tabs/GatewaySystemTab';
import { GatewayArpCard, GatewayRoutingTab } from './gateway-tabs/GatewayRoutingTab';
import { GatewayRulesTab } from './gateway-tabs/GatewayRulesTab';
import { GatewayShaperTab } from './gateway-tabs/GatewayShaperTab';
import { GatewaySyncTab } from './gateway-tabs/GatewaySyncTab';
import { GatewayVpnTab } from './gateway-tabs/GatewayVpnTab';
import { vendorLabels } from './gateway-tabs/_formatters';
import { ifGatewayCan } from './gateway-tabs/gatewayWrites';
import {
  PendingChangesBadge,
  PendingChangesDrawer,
} from '@/components/gateways';
import { MikroTikSystemTab } from './mikrotik-tabs/MikroTikSystemTab';
import { MikroTikServicesCard } from './mikrotik-tabs/MikroTikServicesCard';
import { MikroTikInterfacesTab } from './mikrotik-tabs/MikroTikInterfacesTab';
import { MikroTikIpTab } from './mikrotik-tabs/MikroTikIpTab';
import { MikroTikDhcpTab } from './mikrotik-tabs/MikroTikDhcpTab';
import { MikroTikFirewallTab } from './mikrotik-tabs/MikroTikFirewallTab';
import { MikroTikDnsTab } from './mikrotik-tabs/MikroTikDnsTab';
import { MikroTikVpnTab } from './mikrotik-tabs/MikroTikVpnTab';
import { MikroTikHotspotTab } from './mikrotik-tabs/MikroTikHotspotTab';
import { MikroTikQueuesTab } from './mikrotik-tabs/MikroTikQueuesTab';
import { MikroTikFirmwareTab } from './mikrotik-tabs/MikroTikFirmwareTab';
import { MikroTikBackupTab } from './mikrotik-tabs/MikroTikBackupTab';
import { MikroTikTopologyTab } from './mikrotik-tabs/MikroTikTopologyTab';
import { MikroTikSnmpTab } from './mikrotik-tabs/MikroTikSnmpTab';
import { OpenWrtTab } from './openwrt-tabs/OpenWrtTab';
import type { Answer } from '@/lib/api/asked';
import { getApiErrorMessage, isNotFoundError } from '@/lib/api/errors';
import { ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import { isDeviceBusyError, isDeviceBusyReason, liveReadQueryOptions, pollUntilFinal } from '@/lib/api/liveRead';
import { everySite } from '@/lib/api/everyRow';
import { LiveReadStatus } from '@/components/ui/live-read-status';
import { DateTimeText } from '@/components/ui/date-time-text';
import { formatDateTime } from '@/lib/formatLocale';
import { zonedTime } from '@/lib/zonedTime';
import { statusText } from '@/lib/statusText';
import { formatElapsedMs } from '@/lib/duration';
import { passedTestToast } from './gatewayTestResultLine';
import { hostOverrideName, natRuleName, portForwardName, reservationName, ruleName } from './gateway-tabs/gatewayRowNames';
import { gatewaySyncErrorText, syncSectionErrorsText } from './gateway-tabs/gatewaySyncError';
import { serverNote } from './serverNote';

// ─── Component ─────────────────────────────────────────────────────────

export default function GatewayDetailPage() {
  const { id, tab } = useParams<{ id: string; tab?: string }>();
  // Reads that answered 501 (the gateway cannot answer them): not failures, so not in the partial-load banner.
  const navigate = useNavigate();
  const { t } = useTranslation('firewall');
  // The server's own rules (modules/firewall/gateway_api.py); MikroTik and OpenWrt changes go through their own routes.
  const mayWrite = useMayWrite('firewall.manage_rules');
  const mayAdmin = useMayWrite('firewall.admin');
  // A test or a ping takes no more of the role than looking, but "write" at the gateway's site.
  const mayTest = useMayWrite('firewall.view', undefined, 'write');
  const mayWriteNetwork = useMayWrite('network:write');
  const mayWriteFirewall = useMayWrite('firewall:write');
  const viewOnly = !mayWrite && !mayAdmin && !mayWriteNetwork && !mayWriteFirewall;
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const ask = useAskedRequest();
  const configDownload = useGatewayConfigDownload(id);
  const mayExportConfig = useMayExportConfig();

  // Valid tab keys · URL param is validated against this set
  const VALID_TABS = new Set([
    'overview', 'rules', 'nat', 'vpn', 'interfaces', 'dhcp', 'dns',
    'aliases', 'routing', 'ids', 'shaper', 'services', 'backups',
    'system', 'monitoring', 'diagnostics', 'logs', 'sync',
  ]);
  // MikroTik renders a distinct tab set (9 tabs). The
  // pfSense-shaped queries below stay enabled-gated via `activeTab` so
  // they never fire for MikroTik (no MikroTik tab key matches any of
  // them), the queries become inert and the MikroTik tab branch
  // returns before the pfSense JSX is rendered. We use a custom key
  // for the VPN tab so it does not collide with the pfSense VPN tab
  // key (``vpn``), which would re-enable the pfSense queries.
  const MIKROTIK_TABS = new Set([
    'system', 'interfaces', 'ip', 'dhcp', 'firewall',
    'dns', 'mtk-vpn', 'hotspot', 'queues',
    // firmware lifecycle / backup / topology / SNMP CRUD
    'mtk-firmware', 'mtk-backup', 'mtk-topology', 'mtk-snmp', 'mtk-diagnostics', 'logs', 'sync',
  ]);
  const allValid = new Set<string>([...VALID_TABS, ...MIKROTIK_TABS]);
  const activeTab = tab && allValid.has(tab) ? tab : 'overview';
  const setActiveTab = useCallback(
    (value: string) => navigate(`/firewall/gateways/${id}/${value}`, { replace: true }),
    [id, navigate],
  );
  // Radix `onValueChange` only fires on the pointer-event branch
  // it manages internally; JS-synthesized `MouseEvent`s on a tab trigger
  // don't reliably reach that branch, so the URL never updates and the
  // automated test sees the tab "click" succeed without the content
  // swap. We attach an explicit click handler that calls `setActiveTab`
  // directly, real pointer clicks still go through `onValueChange`
  // (this becomes a deduplicated no-op because the URL is already
  // there) and synthesized clicks now have a deterministic path to the
  // navigate call. The pattern is applied to every `<TabsTrigger>` via
  // the helper below.
  const tabClick = useCallback(
    (value: string) => (event: MouseEvent<HTMLButtonElement>) => {
      // Honor preventDefault from a wrapping handler / shift-click etc.
      if (event.defaultPrevented) return;
      setActiveTab(value);
    },
    [setActiveTab],
  );
  const [showRebootDialog, setShowRebootDialog] = useState(false);
  // shared open/close state for the Pending Changes drawer.
  // The badge and the drawer are siblings that read/write the same
  // useState pair so the badge can also be a toggle button.
  const [pendingDrawerOpen, setPendingDrawerOpen] = useState(false);

  // ─── CRUD dialog state ──────────────────────────────────────────
  const [showRuleForm, setShowRuleForm] = useState(false);
  // The rule the dialog edits (with the id it is written by); null opens it for a new rule.
  const [editingRule, setEditingRule] = useState<{ rule: any; vid: string } | null>(null);
  const [showDnsForm, setShowDnsForm] = useState(false);
  const [editingDns, setEditingDns] = useState<any>(null);
  const [showDnsDomainForm, setShowDnsDomainForm] = useState(false);
  const [editingDnsDomain, setEditingDnsDomain] = useState<any>(null);
  const [showDhcpStaticForm, setShowDhcpStaticForm] = useState(false);
  const [editingDhcpStatic, setEditingDhcpStatic] = useState<any>(null);
  const [showPortFwdForm, setShowPortFwdForm] = useState(false);
  const [editingPortFwd, setEditingPortFwd] = useState<any>(null);
  const [showSnatForm, setShowSnatForm] = useState(false);
  const [editingSnat, setEditingSnat] = useState<any>(null);
  const [showAliasForm, setShowAliasForm] = useState(false);
  const [editingAlias, setEditingAlias] = useState<any>(null);
  const [showWgServerForm, setShowWgServerForm] = useState(false);
  const [showWgPeerForm, setShowWgPeerForm] = useState(false);
  const [editingWgServer, setEditingWgServer] = useState<any>(null);
  const [editingWgPeer, setEditingWgPeer] = useState<any>(null);
  const [showOvpnForm, setShowOvpnForm] = useState(false);
  const [editingOvpn, setEditingOvpn] = useState<any>(null);
  const [editingShaper, setEditingShaper] = useState<any>(null);
  const [showRouteForm, setShowRouteForm] = useState(false);
  const [editingRoute, setEditingRoute] = useState<any>(null);
  const [showPipeForm, setShowPipeForm] = useState(false);
  const [showQueueForm, setShowQueueForm] = useState(false);
  const [showShaperRuleForm, setShowShaperRuleForm] = useState(false);
  const [showIdsSettings, setShowIdsSettings] = useState(false);
  const [deleteDialog, setDeleteDialog] = useState<{
    open: boolean; label: string; name: string; fn: (confirmed: boolean, answer: Answer) => Promise<any>; keys: string[];
    backupInventory?: GatewayBackupMetadata[];
  }>({ open: false, label: '', name: '', fn: async () => {}, keys: [] });
  const openDelete = (label: string, name: string, fn: (confirmed: boolean, answer: Answer) => Promise<any>, keys: string[], backupInventory?: GatewayBackupMetadata[]) =>
    setDeleteDialog({ open: true, label, name, fn, keys, backupInventory });

  // ─── Gateway data ─────────────────────────────────────────────────

  const { data: gwData, isLoading: gwLoading, isError: gwError, error: gwLoadError, refetch: refetchGw, dataUpdatedAt: gwUpdatedAt } = useQuery({
    queryKey: ['gateways', id],
    queryFn: () => gatewayApi.getById(id!),
    enabled: !!id,
    refetchInterval: pollUntilFinal(30_000),
  });

  const gw: GatewayConnection | undefined = gwData?.data;
  const online = gw ? gatewayOnline(gw) : null;
  usePageSite(gw?.site_id);

  // ─── Sites (for site name display) ────────────────────────────────

  const { data: sitesData } = useQuery({
    queryKey: ['sites', 'selector'],
    queryFn: everySite,
    staleTime: 60_000,
  });
  const sites: Site[] = sitesData?.items ?? [];
  const siteName = gw?.site_id ? sites.find((s) => s.id === gw.site_id)?.name : undefined;

  // ─── Live data queries (loaded per-tab) ───────────────────────────

  const { data: statusData } = useQuery({
    queryKey: ['gateways', id, 'status'],
    queryFn: () => gatewayApi.getStatus(id!),
    enabled: !!id && activeTab === 'overview',
    refetchInterval: pollUntilFinal(30_000),
  });

  const { data: deviceSummaryData, isPending: deviceSummaryPending, isFetching: deviceSummaryFetching, isError: deviceSummaryError, failureReason: deviceSummaryFailure, refetch: retryDeviceSummary } = useQuery({
    queryKey: ['gateways', id, 'device-summary'],
    queryFn: async () => validatedAggregate(await gatewayApi.getDeviceSummary(id!), id!, 'device-summary'),
    ...liveReadQueryOptions(),
    enabled: !!id && activeTab === 'overview',
    refetchInterval: pollUntilFinal(60_000),
  });
  const awaited = useAwaitedRead(id);
  const deviceSummaryLoading = awaited('device-summary', { isPending: deviceSummaryPending, isFetching: deviceSummaryFetching, isError: deviceSummaryError });

  const { data: rulesData, isLoading: rulesLoading } = useQuery({
    queryKey: ['gateways', id, 'firewall-rules'],
    queryFn: () => gatewayApi.getFirewallRules(id!),
    enabled: !!id && activeTab === 'rules',
  });

  const { data: natData, isLoading: natLoading } = useQuery({
    queryKey: ['gateways', id, 'nat-rules'],
    queryFn: () => gatewayApi.getNATRules(id!),
    enabled: !!id && activeTab === 'nat',
  });

  const { data: portFwdData, isLoading: portFwdLoading } = useQuery({
    queryKey: ['gateways', id, 'port-forwards'],
    queryFn: () => gatewayApi.getPortForwards(id!),
    enabled: !!id && activeTab === 'nat',
  });

  const { data: vpnData, isPending: vpnPending, isFetching: vpnFetching, isError: vpnError, refetch: retryVpn } = useQuery({
    queryKey: ['gateways', id, 'vpn'],
    queryFn: async () => validatedAggregate(await gatewayApi.getVPN(id!), id!, 'vpn'),
    ...liveReadQueryOptions(),
    enabled: !!id && activeTab === 'vpn',
  });
  const vpnLoading = vpnPending || vpnFetching;

  // WireGuard and OpenVPN show on the MikroTik VPN tab too (RouterOS answers both reads since bd9efa5cb / ceb1a2ed5).
  const wgOvpnTab = activeTab === 'vpn' || activeTab === 'mtk-vpn';
  const { data: wireguardData, isLoading: wgLoading } = useQuery({
    queryKey: ['gateways', id, 'wireguard'],
    queryFn: () => gatewayApi.getWireGuard(id!),
    enabled: !!id && wgOvpnTab,
  });

  const { data: openvpnData, isLoading: ovpnLoading } = useQuery({
    queryKey: ['gateways', id, 'openvpn'],
    queryFn: () => gatewayApi.getOpenVPN(id!),
    enabled: !!id && wgOvpnTab,
  });

  const { data: ipsecData, isLoading: ipsecLoading } = useQuery({
    queryKey: ['gateways', id, 'ipsec'],
    queryFn: () => gatewayApi.getIPsec(id!),
    enabled: !!id && wgOvpnTab,
  });

  const { data: interfacesData, isLoading: interfacesLoading } = useQuery({
    queryKey: ['gateways', id, 'interfaces'],
    queryFn: () => gatewayApi.getInterfaces(id!),
    enabled: !!id && activeTab === 'interfaces',
  });

  const { data: dhcpData, isLoading: dhcpLoading } = useQuery({
    queryKey: ['gateways', id, 'dhcp'],
    queryFn: () => gatewayApi.getDHCP(id!),
    enabled: !!id && activeTab === 'dhcp',
  });

  const { data: dhcpStaticData, isLoading: dhcpStaticLoading } = useQuery({
    queryKey: ['gateways', id, 'dhcp-static'],
    queryFn: () => gatewayApi.getDHCPStaticMappings(id!),
    enabled: !!id && activeTab === 'dhcp',
  });

  const { data: dnsOverridesData, isLoading: dnsOvLoading } = useQuery({
    queryKey: ['gateways', id, 'dns-overrides'],
    queryFn: () => gatewayApi.getDNSOverrides(id!),
    enabled: !!id && activeTab === 'dns',
  });

  const { data: dnsDomainData, isLoading: dnsDomLoading } = useQuery({
    queryKey: ['gateways', id, 'dns-domain-overrides'],
    queryFn: () => gatewayApi.getDNSDomainOverrides(id!),
    enabled: !!id && activeTab === 'dns',
  });

  const { data: aliasesData, isLoading: aliasesLoading } = useQuery({
    queryKey: ['gateways', id, 'aliases'],
    queryFn: () => gatewayApi.getAliases(id!),
    enabled: !!id && activeTab === 'aliases',
  });

  const { data: staticRoutesData, isLoading: routesLoading } = useQuery({
    queryKey: ['gateways', id, 'static-routes'],
    queryFn: () => gatewayApi.getStaticRoutes(id!),
    enabled: !!id && activeTab === 'routing',
  });

  const { data: routingTableData, isLoading: rtLoading } = useQuery({
    queryKey: ['gateways', id, 'routing-table'],
    queryFn: () => gatewayApi.getRoutingTable(id!),
    enabled: !!id && activeTab === 'routing',
  });

  const { data: arpData, isLoading: arpLoading } = useQuery({
    queryKey: ['gateways', id, 'arp'],
    queryFn: () => gatewayApi.getARPTable(id!),
    // The MikroTik IP tab shows the ARP table too.
    enabled: !!id && (activeTab === 'routing' || activeTab === 'ip'),
  });

  const { data: idsSettingsData } = useQuery({
    queryKey: ['gateways', id, 'ids-settings'],
    queryFn: () => gatewayApi.getIDSSettings(id!),
    enabled: !!id && activeTab === 'ids',
  });

  const { data: idsAlertsData, isLoading: idsAlertsLoading } = useQuery({
    queryKey: ['gateways', id, 'ids-alerts'],
    queryFn: () => gatewayApi.getIDSAlerts(id!, { limit: 500 }),
    enabled: !!id && activeTab === 'ids',
  });

  const { data: shaperPipesData, isLoading: shaperLoading } = useQuery({
    queryKey: ['gateways', id, 'shaper-pipes'],
    queryFn: () => gatewayApi.getShaperPipes(id!),
    enabled: !!id && activeTab === 'shaper',
  });

  const { data: shaperQueuesData } = useQuery({
    queryKey: ['gateways', id, 'shaper-queues'],
    queryFn: () => gatewayApi.getShaperQueues(id!),
    enabled: !!id && activeTab === 'shaper',
  });

  const { data: shaperRulesData } = useQuery({
    queryKey: ['gateways', id, 'shaper-rules'],
    queryFn: () => gatewayApi.getShaperRules(id!),
    enabled: !!id && activeTab === 'shaper',
  });

  const { data: servicesData, isLoading: servicesLoading, isError: servicesError } = useQuery({
    queryKey: ['gateways', id, 'services'],
    queryFn: () => gatewayApi.getServices(id!),
    // The MikroTik System tab lists RouterOS IP services from this read.
    enabled: !!id && (activeTab === 'services' || (gw?.vendor === 'mikrotik' && activeTab === 'system')),
  });

  const { data: backupsData, isLoading: backupsLoading, isFetching: backupsFetching, isError: backupsErrorFlag, refetch: refetchBackups } = useQuery({
    queryKey: ['gateways', id, 'backups'],
    queryFn: () => gatewayApi.getBackups(id!),
    enabled: !!id && activeTab === 'backups',
  });

  const backups = useMemo(
    () => backupsErrorFlag ? null : parseGatewayBackupInventory(backupsData?.data, id ?? ''),
    [backupsData, backupsErrorFlag, id],
  );
  const backupDeleteCurrent = !deleteDialog.keys.includes('backups')
    || (backups !== null && !backupsLoading && !backupsFetching
      && deleteDialog.backupInventory === backups
      && backups.some((backup) => backup.filename === deleteDialog.name));
  useEffect(() => {
    if (!backupDeleteCurrent) setDeleteDialog((current) => current.open ? { ...current, open: false } : current);
  }, [backupDeleteCurrent]);

  const { data: firmwareData, isPending: firmwarePending, isFetching: firmwareFetching, isError: firmwareError, failureReason: firmwareFailure, refetch: retryFirmware } = useQuery({
    queryKey: ['gateways', id, 'firmware'],
    queryFn: async () => validatedSystemRead(await gatewayApi.getFirmware(id!), id!, 'firmware'),
    ...liveReadQueryOptions(),
    enabled: !!id && activeTab === 'overview',
  });

  // Their routes name a gateway of the firewall. Its names come with the health read.
  const routeByName = gw?.vendor === 'opnsense' || gw?.vendor === 'pfsense';
  const { data: healthData, isPending: healthPending, isFetching: healthFetching, isError: healthError, failureReason: healthFailure, refetch: retryHealth } = useQuery({
    queryKey: ['gateways', id, 'health'],
    queryFn: async () => validatedSystemRead(await gatewayApi.getGatewayHealth(id!), id!, 'health'),
    ...liveReadQueryOptions(),
    enabled: !!id && (activeTab === 'overview' || (showRouteForm && routeByName)),
    refetchInterval: pollUntilFinal(30_000),
  });

  const { data: sysLogData, isLoading: sysLogLoading, isFetching: sysLogFetching, isError: sysLogError, refetch: refetchSystemLogs } = useQuery({
    queryKey: ['gateways', id, 'logs-system'],
    queryFn: () => gatewayApi.getSystemLog(id!, { limit: 200 }),
    enabled: !!id && activeTab === 'logs',
  });

  const { data: fwLogData, isLoading: fwLogLoading, isFetching: fwLogFetching, isError: fwLogError, refetch: refetchFirewallLogs } = useQuery({
    queryKey: ['gateways', id, 'logs-firewall'],
    queryFn: () => gatewayApi.getFirewallLog(id!, { limit: 200 }),
    enabled: !!id && activeTab === 'logs',
  });

  const { data: syncLogsData, isLoading: syncLogsLoading } = useQuery({
    queryKey: ['gateways', id, 'sync-logs'],
    queryFn: () => gatewayApi.getSyncLogs(id!, { limit: 50 }),
    enabled: !!id && activeTab === 'sync',
  });

  // ─── Enterprise queries ───────────────────────────────────────────

  const { data: ndpData, isLoading: ndpLoading } = useQuery({
    queryKey: ['gateways', id, 'ndp'],
    queryFn: () => gatewayApi.getNDPTable(id!),
    enabled: !!id && activeTab === 'interfaces',
  });

  const { data: vipData, isLoading: vipLoading } = useQuery({
    queryKey: ['gateways', id, 'vips'],
    queryFn: () => gatewayApi.getVIPStatus(id!),
    enabled: !!id && activeTab === 'interfaces',
  });

  const { data: wgHandshakesData } = useQuery({
    queryKey: ['gateways', id, 'wg-handshakes'],
    queryFn: () => gatewayApi.getWireGuardHandshakes(id!),
    enabled: !!id && wgOvpnTab,
  });

  const { data: _ovpnSessionsData } = useQuery({
    queryKey: ['gateways', id, 'ovpn-sessions'],
    queryFn: () => gatewayApi.getOpenVPNSessions(id!),
    enabled: !!id && activeTab === 'vpn',
  });

  const { data: ipsecStatusData } = useQuery({
    queryKey: ['gateways', id, 'ipsec-status'],
    queryFn: () => gatewayApi.getIPsecStatus(id!),
    enabled: !!id && wgOvpnTab,
  });

  const { data: unboundStatusData } = useQuery({
    queryKey: ['gateways', id, 'unbound-status'],
    queryFn: () => gatewayApi.getUnboundStatus(id!),
    enabled: !!id && activeTab === 'dns',
  });

  const { data: tailscaleData, isPending: tailscalePending, isFetching: tailscaleFetching, isError: tailscaleError, refetch: retryTailscale } = useQuery({
    queryKey: ['gateways', id, 'tailscale'],
    queryFn: async () => validatedAggregate(await gatewayApi.getTailscaleStatus(id!), id!, 'tailscale'),
    ...liveReadQueryOptions(),
    enabled: !!id && activeTab === 'vpn',
  });
  const tailscaleLoading = tailscalePending || tailscaleFetching;

  const { data: netbirdData, isPending: netbirdPending, isFetching: netbirdFetching, isError: netbirdError, refetch: retryNetbird } = useQuery({
    queryKey: ['gateways', id, 'netbird'],
    queryFn: async () => validatedAggregate(await gatewayApi.getNetbirdStatus(id!), id!, 'netbird'),
    ...liveReadQueryOptions(),
    enabled: !!id && activeTab === 'vpn',
  });
  const netbirdLoading = netbirdPending || netbirdFetching;

  const { data: vlanDevicesData, isLoading: vlanDevicesLoading } = useQuery({
    queryKey: ['gateways', id, 'vlan-devices'],
    queryFn: () => gatewayApi.getVLANDevices(id!),
    enabled: !!id && activeTab === 'interfaces',
  });

  const { data: laggDevicesData, isLoading: laggDevicesLoading } = useQuery({
    queryKey: ['gateways', id, 'lagg-devices'],
    queryFn: () => gatewayApi.getLAGGDevices(id!),
    enabled: !!id && activeTab === 'interfaces',
  });

  const { data: virtualIpsData, isLoading: virtualIpsLoading } = useQuery({
    queryKey: ['gateways', id, 'virtual-ips'],
    queryFn: () => gatewayApi.getVirtualIPs(id!),
    enabled: !!id && activeTab === 'interfaces',
  });

  // ─── HAProxy (Load Balancer) ────────────────────────────────────────
  const { data: haproxyData, isPending: haproxyPending, isFetching: haproxyFetching, isError: haproxyError, refetch: retryHaproxy } = useQuery({
    queryKey: ['gateways', id, 'haproxy'],
    queryFn: async () => validatedAggregate(await gatewayApi.getHAProxyStatus(id!), id!, 'haproxy'),
    ...liveReadQueryOptions(),
    enabled: !!id && activeTab === 'services',
  });
  const haproxyLoading = haproxyPending || haproxyFetching;

  // ─── Certificate Management ─────────────────────────────────────────
  const { data: trustData, isPending: trustPending, isFetching: trustFetching, isError: trustError, refetch: refetchTrust } = useQuery({
    queryKey: ['gateways', id, 'trust-overview'],
    queryFn: () => gatewayApi.getTrustOverview(id!),
    enabled: !!id && activeTab === 'system',
    ...liveReadQueryOptions(),
  });

  // ─── ACME / Let's Encrypt ──────────────────────────────────────────
  const { data: acmeData, isPending: acmePending, isFetching: acmeFetching, isError: acmeError, refetch: refetchAcme } = useQuery({
    queryKey: ['gateways', id, 'acme-overview'],
    queryFn: () => gatewayApi.getACMEOverview(id!),
    enabled: !!id && activeTab === 'system',
    ...liveReadQueryOptions(),
  });

  // ─── Syslog Forwarding ─────────────────────────────────────────────
  const { data: syslogData, isLoading: syslogLoading } = useQuery({
    queryKey: ['gateways', id, 'syslog'],
    queryFn: () => gatewayApi.getSyslogDestinations(id!),
    enabled: !!id && activeTab === 'system',
  });

  // ─── Dynamic DNS ───────────────────────────────────────────────────
  const { data: dyndnsData, isLoading: dyndnsLoading } = useQuery({
    queryKey: ['gateways', id, 'dyndns'],
    queryFn: () => gatewayApi.getDynDNSAccounts(id!),
    enabled: !!id && activeTab === 'dns',
  });

  // ─── Captive Portal ───────────────────────────────────────────────
  const { data: captivePortalData, isLoading: captivePortalLoading } = useQuery({
    queryKey: ['gateways', id, 'captive-portal'],
    queryFn: () => gatewayApi.getCaptivePortalZones(id!),
    enabled: !!id && activeTab === 'services',
  });
  // Who is signed in, read only where the gateway has a portal zone (OPNsense).
  const captiveZoneCount = (captivePortalData?.data?.captive_portal_zones ?? []).length;
  const { data: captiveSessionsData, isLoading: captiveSessionsLoading, isError: captiveSessionsError, refetch: retryCaptiveSessions } = useQuery({
    queryKey: ['gateways', id, 'captive-portal-sessions'],
    queryFn: () => gatewayApi.getCaptivePortalSessions(id!),
    enabled: !!id && activeTab === 'services' && captiveZoneCount > 0,
    refetchInterval: pollUntilFinal(30_000),
  });

  // ─── HA / Config Sync ─────────────────────────────────────────────
  const { data: haStatusData, isLoading: haStatusLoading } = useQuery({
    queryKey: ['gateways', id, 'ha-status'],
    queryFn: () => gatewayApi.getHAStatus(id!),
    enabled: !!id && activeTab === 'system',
  });

  // ─── Kea DHCP ─────────────────────────────────────────────────────
  const { data: keaSubnetsData, isLoading: keaSubnetsLoading } = useQuery({
    queryKey: ['gateways', id, 'kea-dhcpv4-subnets'],
    queryFn: () => gatewayApi.getKeaDHCPv4Subnets(id!),
    enabled: !!id && activeTab === 'dhcp',
  });

  const { data: keaV6SubnetsData, isLoading: keaV6SubnetsLoading } = useQuery({
    queryKey: ['gateways', id, 'kea-dhcpv6-subnets'],
    queryFn: () => gatewayApi.getKeaDHCPv6Subnets(id!),
    enabled: !!id && activeTab === 'dhcp',
  });

  const { data: keaReservationsData, isLoading: keaReservationsLoading } = useQuery({
    queryKey: ['gateways', id, 'kea-dhcpv4-reservations'],
    queryFn: () => gatewayApi.getKeaDHCPv4Reservations(id!),
    enabled: !!id && activeTab === 'dhcp',
  });

  const { data: keaLeasesData, isLoading: keaLeasesLoading } = useQuery({
    queryKey: ['gateways', id, 'kea-dhcpv4-leases'],
    queryFn: () => gatewayApi.getKeaDHCPv4Leases(id!),
    enabled: !!id && activeTab === 'dhcp',
  });

  const { data: idsRulesetsData } = useQuery({
    queryKey: ['gateways', id, 'ids-rulesets'],
    queryFn: () => gatewayApi.getIDSRulesets(id!),
    enabled: !!id && activeTab === 'ids',
  });

  const { data: idsRulesData, isLoading: idsRulesLoading } = useQuery({
    queryKey: ['gateways', id, 'ids-rules'],
    queryFn: () => gatewayApi.getIDSRules(id!),
    enabled: !!id && activeTab === 'ids',
  });

  const { data: idsStatusData } = useQuery({
    queryKey: ['gateways', id, 'ids-status'],
    queryFn: () => gatewayApi.getIDSStatus(id!),
    enabled: !!id && activeTab === 'ids',
  });

  const { data: packagesData, isLoading: packagesLoading } = useQuery({
    queryKey: ['gateways', id, 'packages'],
    queryFn: () => gatewayApi.getInstalledPackages(id!),
    enabled: !!id && activeTab === 'system',
  });

  // OPNsense only: the changelogs in core/firmware/info (419459b89). Others have no such read.
  const { data: changelogData } = useQuery({
    queryKey: ['gateways', id, 'firmware-changelog'],
    queryFn: () => gatewayApi.getFirmwareChangelog(id!),
    enabled: !!id && activeTab === 'system' && gw?.vendor === 'opnsense',
  });

  const { data: pluginsData } = useQuery({
    queryKey: ['gateways', id, 'plugins'],
    queryFn: () => gatewayApi.getInstalledPlugins(id!),
    enabled: !!id && activeTab === 'system',
  });

  const { data: cronData, isLoading: cronLoading } = useQuery({
    queryKey: ['gateways', id, 'cron-jobs'],
    queryFn: () => gatewayApi.getCronJobs(id!),
    enabled: !!id && activeTab === 'system',
  });

  const { data: connectionsData, isLoading: connectionsLoading } = useQuery({
    queryKey: ['gateways', id, 'connections'],
    queryFn: () => gatewayApi.getConnections(id!),
    enabled: !!id && activeTab === 'diagnostics',
  });

  // Monitoring queries (temperature/disk/traffic/pfInfo) moved into
  // GatewayMonitoringTab · that tab owns its own data fetching.

  // ─── 1:1 NAT ─────────────────────────────────────────────────────
  const { data: oneToOneNatData, isLoading: oneToOneNatLoading } = useQuery({
    queryKey: ['gateways', id, 'onetoone-nat'],
    queryFn: () => gatewayApi.getOneToOneNatRules(id!),
    enabled: !!id && activeTab === 'nat',
  });

  // ─── Bridges ──────────────────────────────────────────────────────
  const { data: bridgesData, isLoading: bridgesLoading } = useQuery({
    queryKey: ['gateways', id, 'bridges'],
    queryFn: () => gatewayApi.getBridges(id!),
    enabled: !!id && activeTab === 'interfaces',
  });

  // ─── DHCP Relay ───────────────────────────────────────────────────
  const { data: dhcpRelayData, isLoading: dhcpRelayLoading } = useQuery({
    queryKey: ['gateways', id, 'dhcp-relay'],
    queryFn: () => gatewayApi.getDhcpRelay(id!),
    enabled: !!id && activeTab === 'dhcp',
  });

  // ─── Web Proxy / Squid ────────────────────────────────────────────
  const { data: proxyData, isPending: proxyPending, isFetching: proxyFetching, isError: proxyError, refetch: retryProxy } = useQuery({
    queryKey: ['gateways', id, 'proxy'],
    queryFn: async () => validatedAggregate(await gatewayApi.getProxySettings(id!), id!, 'proxy'),
    ...liveReadQueryOptions(),
    enabled: !!id && activeTab === 'services',
  });
  const proxyLoading = proxyPending || proxyFetching;
  const { data: proxyBlacklistsData, isLoading: proxyBlacklistsLoading } = useQuery({
    queryKey: ['gateways', id, 'proxy-blacklists'],
    queryFn: () => gatewayApi.getProxyBlacklists(id!),
    enabled: !!id && activeTab === 'services',
  });

  // ─── CrowdSec ────────────────────────────────────────────────────
  const { data: crowdsecData, isPending: crowdsecPending, isFetching: crowdsecFetching, isError: crowdsecError, refetch: retryCrowdsec } = useQuery({
    queryKey: ['gateways', id, 'crowdsec'],
    queryFn: async () => validatedAggregate(await gatewayApi.getCrowdSecStatus(id!), id!, 'crowdsec'),
    ...liveReadQueryOptions(),
    enabled: !!id && activeTab === 'ids',
  });
  const crowdsecLoading = crowdsecPending || crowdsecFetching;

  // Telegraf/Monit/NetFlow/HealthCheck queries moved into GatewayMonitoringTab.

  // ─── Cross-cutting: Config Diff ───────────────────────────────────
  const { data: configDiffData, isPending: configDiffPending, isFetching: configDiffFetching, isError: configDiffError, refetch: refetchConfigDiff } = useQuery({
    queryKey: ['gateways', id, 'config-diff'],
    queryFn: () => gatewayApi.getConfigDiff(id!),
    enabled: !!id && activeTab === 'backups' && mayExportConfig,
    ...liveReadQueryOptions(),
  });

  // ─── Cross-cutting: Certificate Expiry ────────────────────────────
  const { data: certExpiryData, isPending: certExpiryPending, isFetching: certExpiryFetching, isError: certExpiryError, refetch: refetchCertExpiry } = useQuery({
    queryKey: ['gateways', id, 'cert-expiry'],
    queryFn: () => gatewayApi.getCertificateExpiry(id!, 30),
    enabled: !!id && activeTab === 'system',
    ...liveReadQueryOptions(),
  });

  // ─── Mutations ────────────────────────────────────────────────────

  const testMutation = useMutation({
    mutationFn: () => gatewayApi.testExisting(id!),
    onSuccess: (res) => {
      const r = res.data;
      if (r.success) {
        toast(passedTestToast(t('GatewayDetailPage.toasts.connectionOk'), { ...r, hostname: r.hostname || gw?.host }));
      } else {
        toast({ title: t('GatewayDetailPage.toasts.connectionFailed'), description: connectionReason(t, r.message, gw?.vendor), variant: 'destructive' });
      }
      queryClient.invalidateQueries({ queryKey: ['gateways', id] });
    },
    onError: (err: any) => {
      toast({ title: t('GatewayDetailPage.toasts.error'), description: getApiErrorMessage(err, t('GatewayDetailPage.toasts.testFailed')), variant: 'destructive' });
    },
  });

  const syncMutation = useMutation({
    // The sync runs inline and a failed one answers 200 with status "failed". A full rule sync is asked for but not
    // performed yet (full_sync_performed: false), so the toast does not say "Full sync has been started".
    mutationFn: () => gatewayApi.triggerSync(id!, true).then(throwIfSyncFailed),
    onSuccess: (res) => {
      toast({
        title: t('GatewayDetailPage.toasts.syncDone'),
        description: res.data?.full_sync_performed === false ? t('GatewayDetailPage.toasts.syncStatusOnly') : undefined,
      });
      queryClient.invalidateQueries({ queryKey: ['gateways', id] });
    },
    onError: (err: any) => {
      // A sync that found the gateway busy (another sync or a poll talking to
      // it) sent it nothing: say so plainly, not as a failure.
      if (isDeviceBusyError(err)) {
        toast({ title: t('GatewayDetailPage.toasts.deviceBusy'), description: getApiErrorMessage(err) });
        return;
      }
      queryClient.invalidateQueries({ queryKey: ['gateways', id] });
      toast({ title: t('GatewayDetailPage.toasts.syncFailed'), description: getApiErrorMessage(err, t('GatewayDetailPage.toasts.syncFailedDesc')), variant: 'destructive' });
    },
  });

  // Generic write helper with toast + invalidation
  const writeOp = (
    mutationFn: (confirmed: boolean) => Promise<any>,
    successMsg: string,
    invalidateKeys: string[],
  ) => {
    const reread = () =>
      invalidateKeys.forEach((k) => queryClient.invalidateQueries({ queryKey: ['gateways', id, k] }));
    ask(mutationFn)
      .then((res) => {
        if (res === undefined) return;
        const r: GatewayWriteResponse = res.data;
        if (r.success) {
          toast({ title: successMsg, description: serverNote(res) ?? undefined });
        } else {
          toast({ title: t('GatewayDetailPage.toasts.operationFailed'), description: r.message, variant: 'destructive' });
        }
        reread();
      })
      .catch((err: any) => {
        // A refused write (404: the item is gone from the gateway; 409: the gateway cannot change it) re-reads the
        // lists too, so a row that no longer exists does not stay on the page.
        reread();
        toast({ title: t('GatewayDetailPage.toasts.error'), description: getApiErrorMessage(err, t('GatewayDetailPage.toasts.requestFailed')), variant: 'destructive' });
      });
  };

  const serviceControlMutation = useMutation({
    mutationFn: ({ serviceName, action }: { serviceName: string; action: 'start' | 'stop' | 'restart' }) =>
      ask((confirmed) => gatewayApi.controlService(id!, serviceName, { action }, confirmed)),
    onSuccess: (res) => {
      if (res === undefined) return;
      const r: GatewayWriteResponse = res.data;
      toast({ title: r.success ? t('GatewayDetailPage.toasts.serviceUpdated') : t('GatewayDetailPage.toasts.failed'), description: r.success ? serverNote(res) ?? undefined : r.message, variant: r.success ? 'default' : 'destructive' });
      queryClient.invalidateQueries({ queryKey: ['gateways', id, 'services'] });
    },
    onError: (err: any) => {
      // An unclear answer (502) may still have started or stopped it.
      queryClient.invalidateQueries({ queryKey: ['gateways', id, 'services'] });
      toast({ title: t('GatewayDetailPage.toasts.error'), description: getApiErrorMessage(err, t('GatewayDetailPage.toasts.serviceControlFailed')), variant: 'destructive' });
    },
  });

  const rebootMutation = useMutation({
    mutationFn: () => ask((confirmed) => gatewayApi.rebootGateway(id!, confirmed)),
    onSuccess: (res) => {
      if (res === undefined) return;
      toast({ title: t('GatewayDetailPage.toasts.rebootInitiated'), description: t('GatewayDetailPage.toasts.rebootInitiatedDesc') });
      setShowRebootDialog(false);
    },
    onError: (err: any) => {
      toast({ title: t('GatewayDetailPage.toasts.rebootFailed'), description: getApiErrorMessage(err, t('GatewayDetailPage.toasts.error')), variant: 'destructive' });
    },
  });

  // Diagnostic mutations (host is supplied by GatewayDiagnosticsTab via mutate()). A failed request says why,
  // in the API's words (not the client's exception name), instead of disappearing.
  const diagnosticErrorToast = (label: string) => (err: any) => {
    const raw = getApiErrorMessage(err, t('GatewayDetailPage.toasts.requestFailed'));
    const detail = typeof raw === 'string' ? raw : JSON.stringify(raw);
    const truncated = detail.length > 160 ? `${detail.slice(0, 160)}…` : detail;
    toast({ title: t('GatewayDetailPage.toasts.diagnosticFailed', { label }), description: truncated, variant: 'destructive' });
  };
  const pingMutation = useMutation({
    mutationFn: (host: string) => gatewayApi.runPing(id!, { host, count: 4 }),
    onError: diagnosticErrorToast(t('GatewayDetailPage.diagnostics.ping')),
  });
  const traceMutation = useMutation({
    mutationFn: (host: string) => gatewayApi.runTraceroute(id!, { host }),
    onError: diagnosticErrorToast(t('GatewayDetailPage.diagnostics.traceroute')),
  });
  const dnsLookupMutation = useMutation({
    mutationFn: (host: string) => gatewayApi.runDNSLookup(id!, { hostname: host }),
    onError: diagnosticErrorToast(t('GatewayDetailPage.diagnostics.dnsLookup')),
  });

  // ─── Loading state ────────────────────────────────────────────────

  if (gwLoading) {
    return (
      <div className="space-y-6">
        <Skeleton className="h-12 w-1/3" />
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {[...Array(4)].map((_, i) => <Skeleton key={i} className="h-28" />)}
        </div>
        <Skeleton className="h-[400px]" />
        {/* Grey blocks say nothing to a screen reader; this does (last: no gap above the first block). */}
        <span role="status" className="sr-only">{t('common:loading')}</span>
      </div>
    );
  }

  // Only a 404 means it does not exist; any other failure is a load error with a retry.
  if (gwError && !gw && !isNotFoundError(gwLoadError)) {
    return <ErrorState error={gwLoadError} onRetry={() => void refetchGw()} back={{ label: t('GatewayDetailPage.notFound.back'), to: '/firewall/gateways' }} />;
  }

  if (!gw) {
    return (
      <div className="text-center py-20 space-y-4">
        <AlertCircle className="h-16 w-16 mx-auto text-muted-foreground" />
        <h1 className="text-xl font-semibold">{t('GatewayDetailPage.notFound.title')}</h1>
        <Button asChild variant="outline"><Link to="/firewall/gateways">
          <ArrowLeft className="h-4 w-4 mr-2" /> {t('GatewayDetailPage.notFound.back')}
        </Link></Button>
      </div>
    );
  }

  // Why the last sync failed, on every tab set: OpenWrt has neither an Overview row nor a Sync log for it. A gateway
  // that was busy was skipped, not failed.
  const syncProblem = gw.sync_status === 'failed' && gw.last_sync_error && !isDeviceBusyReason(gw.last_sync_error) ? (
    <p role="status" className="text-sm text-destructive wrap-anywhere">
      {t('GatewayDetailPage.lastSyncFailed', { reason: gatewaySyncErrorText(t, gw.last_sync_error) })}
    </p>
  ) : null;

  // The sync history is FreeSDN's own record (not a device read), so the MikroTik tab set shows it too.
  const syncLogs = syncLogsData?.data ?? [];
  const arpEntries = arpData?.data?.arp_entries ?? [];
  const services = servicesData?.data?.services ?? [];

  const syncLogColumns: DataTableColumn<any>[] = [
    { id: 'started', header: t('GatewayDetailPage.syncLogColumns.started'), accessorKey: 'started_at', sortable: true, className: 'min-w-32', cell: (r: any) => (
      <DateTimeText value={new Date(r.started_at)} className="text-sm" />
    )},
    { id: 'status', header: t('GatewayDetailPage.syncLogColumns.status'), cell: (r: any) => (
      <Badge variant={r.status === 'success' ? 'success' : r.status === 'failed' ? 'destructive' : 'secondary'}>
        {t(`GatewayListPage.syncStatus.${r.status}`, { defaultValue: r.status })}
      </Badge>
    )},
    { id: 'duration', header: t('GatewayDetailPage.syncLogColumns.duration'), cell: (r: any) => (
      <span className="whitespace-nowrap text-sm">{r.duration_ms ? formatElapsedMs(r.duration_ms) : '-'}</span>
    )},
    { id: 'synced', header: t('GatewayDetailPage.syncLogColumns.itemsSynced'), accessorKey: 'items_synced' },
    // No sync writes items_failed (the column read 0 on every row). A periodic sync that could not read or could not
    // store a section names it in details.errors and leaves error empty, whatever its status: show the section then.
    { id: 'error', header: t('GatewayDetailPage.syncLogColumns.error'), accessorKey: 'error', cell: (r: any) => {
      const parts = r.details && typeof r.details.errors === 'object' && r.details.errors ? syncSectionErrorsText(t, r.details.errors, r.details.not_stored) : '';
      const text = r.error || parts || '-';
      return <span title={text} className="text-xs text-muted-foreground line-clamp-3 break-words min-w-48 max-w-xs">{text}</span>;
    }},
  ];

  // The log reads answer on RouterOS too (dfcf30fae): the MikroTik tab set has the Logs tab.
  const sysLogs = sysLogError || sysLogFetching ? null : parseGatewayLogInventory(sysLogData?.data, id ?? '', gw.vendor);
  const fwLogs = fwLogError || fwLogFetching ? null : parseGatewayLogInventory(fwLogData?.data, id ?? '', gw.vendor);

  const logColumns: DataTableColumn<GatewayLogEntry>[] = [
    { id: 'timestamp', header: t('GatewayDetailPage.logColumns.time'), accessorKey: 'timestamp', sortable: true, className: 'min-w-32', cell: (r) => (
      // OPNsense's log times carry their offset: shown in the reader's time; a time with no zone stays as the box gave it.
      <span className="text-xs font-mono">{zonedTime(r.timestamp)}</span>
    )},
    { id: 'process', header: t('GatewayDetailPage.logColumns.process'), accessorKey: 'process' },
    { id: 'message', header: t('GatewayDetailPage.logColumns.message'), accessorKey: 'message', cell: (r) => (
      <span className="text-xs font-mono max-w-[600px] block whitespace-pre-wrap break-words">{r.message}</span>
    )},
  ];

  // ─── MikroTik render path ─────────────────────────────────────────
  // RouterOS uses a completely different domain layout (no pfSense
  // aliases / IDS / shaper / OpenVPN / etc), so we render a slim
  // 5-tab UI here and return before the pfSense JSX below.
  if (gw.vendor === 'mikrotik') {
    const mtkVendorLabel = vendorLabels[gw.vendor] || gw.vendor;
    const mtkActiveTab = MIKROTIK_TABS.has(activeTab) ? activeTab : 'system';
    return (
      <div className="space-y-6">
        <PageHeader
          icon={Server}
          title={gw.name}
          subtitle={`${t('GatewayDetailPage.header.subtitle', { vendor: mtkVendorLabel, host: gw.host, port: gw.port })}${siteName ? ` · ${siteName}` : ''}`}
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <Button asChild variant="outline" size="sm"><Link to="/firewall/gateways">
                <ArrowLeft className="h-4 w-4 mr-2" /> {t('GatewayDetailPage.actions.back')}
              </Link></Button>
              <PendingChangesBadge
                vendor={gw.vendor}
                gatewayId={id!}
                open={pendingDrawerOpen}
                onOpenChange={setPendingDrawerOpen}
              />
              <Button
                variant="outline"
                size="sm"
                onClick={() => syncMutation.mutate()}
                disabled={!mayWrite || syncMutation.isPending}
              >
                {syncMutation.isPending ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <RefreshCw className="h-4 w-4 mr-1" />
                )}
                {t('GatewayDetailPage.actions.sync')}
              </Button>
            </div>
          }
        />
        <ViewOnlyNote show={viewOnly} />
        {syncProblem}
        <PendingChangesDrawer
          open={pendingDrawerOpen}
          onOpenChange={setPendingDrawerOpen}
          vendor={gw.vendor}
          gatewayId={id!}
          gatewayName={gw.name}
        />
        <StaleReadBanner show={gwError} updatedAt={gwUpdatedAt} onRetry={() => void refetchGw()} />
        <GatewayReadProblems gatewayId={id!} />

        <StatsGrid
          columns={3}
          stats={[
            {
              title: t('GatewayDetailPage.stats.status'),
              value:
                online === true
                  ? t('GatewayDetailPage.stats.online')
                  : online === false
                    ? t('GatewayDetailPage.stats.offline')
                    : t('GatewayDetailPage.stats.unknown'),
              icon: online ? Wifi : WifiOff,
              variant:
                online === true
                  ? 'success'
                  : online === false
                    ? 'destructive'
                    : 'default',
            },
            {
              title: t('GatewayDetailPage.stats.version'),
              value: gw.detected_version || '-',
              icon: Settings,
              variant: 'primary',
              description: gw.detected_hostname || undefined,
            },
            {
              title: t('GatewayDetailPage.stats.lastSync'),
              value: gw.last_sync_at
                ? formatDateTime(new Date(gw.last_sync_at), 'date')
                : t('GatewayDetailPage.stats.never'),
              icon: Clock,
              variant: gw.sync_status === 'failed' ? 'destructive' : 'primary',
              description: gw.sync_status ? statusText(t, gw.sync_status) : undefined,
            },
          ]}
        />

        <Tabs value={mtkActiveTab} onValueChange={setActiveTab}>
          <TabsList>
            <TabsTrigger value="system" data-testid="tab-system" onClick={tabClick('system')}>{t('GatewayDetailPage.tabs.system')}</TabsTrigger>
            <TabsTrigger value="interfaces" data-testid="tab-interfaces" onClick={tabClick('interfaces')}>{t('GatewayDetailPage.tabs.interfaces')}</TabsTrigger>
            <TabsTrigger value="ip" data-testid="tab-ip" onClick={tabClick('ip')}>{t('GatewayDetailPage.tabs.ip')}</TabsTrigger>
            <TabsTrigger value="dhcp" data-testid="tab-dhcp" onClick={tabClick('dhcp')}>{t('GatewayDetailPage.tabs.dhcp')}</TabsTrigger>
            <TabsTrigger value="firewall" data-testid="tab-firewall" onClick={tabClick('firewall')}>{t('GatewayDetailPage.tabs.firewall')}</TabsTrigger>
            <TabsTrigger value="dns" data-testid="tab-dns" onClick={tabClick('dns')}>{t('GatewayDetailPage.tabs.dns')}</TabsTrigger>
            <TabsTrigger value="mtk-vpn" data-testid="tab-mtk-vpn" onClick={tabClick('mtk-vpn')}>{t('GatewayDetailPage.tabs.vpn')}</TabsTrigger>
            <TabsTrigger value="hotspot" data-testid="tab-hotspot" onClick={tabClick('hotspot')}>{t('GatewayDetailPage.tabs.hotspot')}</TabsTrigger>
            <TabsTrigger value="queues" data-testid="tab-queues" onClick={tabClick('queues')}>{t('GatewayDetailPage.tabs.queues')}</TabsTrigger>
            <TabsTrigger value="mtk-firmware" data-testid="tab-mtk-firmware" onClick={tabClick('mtk-firmware')}>{t('GatewayDetailPage.tabs.firmware')}</TabsTrigger>
            <TabsTrigger value="mtk-backup" data-testid="tab-mtk-backup" onClick={tabClick('mtk-backup')}>{t('GatewayDetailPage.tabs.backup')}</TabsTrigger>
            <TabsTrigger value="mtk-topology" data-testid="tab-mtk-topology" onClick={tabClick('mtk-topology')}>{t('GatewayDetailPage.tabs.topology')}</TabsTrigger>
            <TabsTrigger value="mtk-snmp" data-testid="tab-mtk-snmp" onClick={tabClick('mtk-snmp')}>{t('GatewayDetailPage.tabs.snmp')}</TabsTrigger>
            <TabsTrigger value="mtk-diagnostics" data-testid="tab-mtk-diagnostics" onClick={tabClick('mtk-diagnostics')}>{t('GatewayDetailPage.tabs.diagnostics')}</TabsTrigger>
            <TabsTrigger value="logs" data-testid="tab-logs" onClick={tabClick('logs')}>{t('GatewayDetailPage.tabs.logs')}</TabsTrigger>
            <TabsTrigger value="sync" data-testid="tab-sync" onClick={tabClick('sync')}>{t('GatewayDetailPage.tabs.syncLog')}</TabsTrigger>
          </TabsList>
          <LiveReadStatus deviceId={id} className="mt-3" />

          <TabsContent value="system" className="mt-6 space-y-6">
            <MikroTikSystemTab
              controllerId={id!}
              isActive={mtkActiveTab === 'system'}
              gatewayName={gw.name}
            />
            <MikroTikServicesCard services={services} loading={servicesLoading} error={servicesError} />
          </TabsContent>
          <TabsContent value="interfaces" className="mt-6">
            <MikroTikInterfacesTab
              controllerId={id!}
              isActive={mtkActiveTab === 'interfaces'}
              gatewayName={gw.name}
            />
          </TabsContent>
          <TabsContent value="ip" className="mt-6 space-y-6">
            <MikroTikIpTab
              controllerId={id!}
              isActive={mtkActiveTab === 'ip'}
              gatewayName={gw.name}
            />
            <GatewayArpCard arpEntries={arpEntries} arpLoading={arpLoading} />
          </TabsContent>
          <TabsContent value="dhcp" className="mt-6">
            <MikroTikDhcpTab
              controllerId={id!}
              isActive={mtkActiveTab === 'dhcp'}
              gatewayName={gw.name}
            />
          </TabsContent>
          <TabsContent value="firewall" className="mt-6">
            <MikroTikFirewallTab
              controllerId={id!}
              isActive={mtkActiveTab === 'firewall'}
              gatewayName={gw.name}
            />
          </TabsContent>
          <TabsContent value="dns" className="mt-6">
            <MikroTikDnsTab
              controllerId={id!}
              isActive={mtkActiveTab === 'dns'}
              gatewayName={gw.name}
            />
          </TabsContent>
          <TabsContent value="mtk-vpn" className="mt-6 space-y-6">
            {/* The shared WireGuard, OpenVPN and IPsec cards, read-only: RouterOS takes no WireGuard or OpenVPN
                configuration write from this page, only the end of an OpenVPN session. IPsec is read since 1502b01c2
                (peers, policies, SAs and installed policies in pfSense's shapes); its rows carry no RouterOS ids, so
                there is no connect, disconnect or apply. Tailscale it does not read. */}
            <GatewayVpnTab
              sections={['wireguard', 'openvpn', 'ipsec']}
              configWrites={false}
              wgServers={wireguardData?.data?.servers ?? []}
              wgPeers={wireguardData?.data?.peers ?? []}
              wgLoading={wgLoading}
              wgHandshakesData={wgHandshakesData}
              onAddWgServer={() => {}}
              onAddWgPeer={() => {}}
              onDeleteWgServer={() => {}}
              onDeleteWgPeer={() => {}}
              ovpnInstances={openvpnData?.data?.instances ?? []}
              ovpnSessions={openvpnData?.data?.sessions ?? []}
              ovpnLoading={ovpnLoading}
              onAddOvpn={() => {}}
              onDeleteOvpnInstance={() => {}}
              onKillOvpnSession={(s) => writeOp(() => gatewayApi.killOpenVPNSession(id!, s.id || s.common_name), t('GatewayDetailPage.success.sessionKilled'), ['openvpn'])}
              ipsecPhase1={ipsecData?.data?.phase1 ?? []}
              ipsecPhase2={ipsecData?.data?.phase2 ?? []}
              ipsecLoading={ipsecLoading}
              ipsecStatusData={ipsecStatusData}
              tailscaleData={undefined}
              tailscaleLoading={false}
              vpn={undefined}
              vpnLoading={false}
            />
            <MikroTikVpnTab
              controllerId={id!}
              isActive={mtkActiveTab === 'mtk-vpn'}
              gatewayName={gw.name}
            />
          </TabsContent>
          <TabsContent value="hotspot" className="mt-6">
            <MikroTikHotspotTab
              controllerId={id!}
              isActive={mtkActiveTab === 'hotspot'}
              gatewayName={gw.name}
            />
          </TabsContent>
          <TabsContent value="queues" className="mt-6">
            <MikroTikQueuesTab
              controllerId={id!}
              isActive={mtkActiveTab === 'queues'}
              gatewayName={gw.name}
            />
          </TabsContent>
          <TabsContent value="mtk-firmware" className="mt-6">
            <MikroTikFirmwareTab
              controllerId={id!}
              isActive={mtkActiveTab === 'mtk-firmware'}
            />
          </TabsContent>
          <TabsContent value="mtk-backup" className="mt-6">
            <MikroTikBackupTab
              controllerId={id!}
              isActive={mtkActiveTab === 'mtk-backup'}
            />
          </TabsContent>
          <TabsContent value="mtk-topology" className="mt-6">
            <MikroTikTopologyTab
              controllerId={id!}
              isActive={mtkActiveTab === 'mtk-topology'}
            />
          </TabsContent>
          <TabsContent value="mtk-snmp" className="mt-6">
            <MikroTikSnmpTab
              controllerId={id!}
              isActive={mtkActiveTab === 'mtk-snmp'}
            />
          </TabsContent>
          <TabsContent value="mtk-diagnostics" className="mt-6 space-y-6">
            <GatewayDiagnosticsTab
              ping={pingMutation}
              traceroute={traceMutation}
              dnsLookup={dnsLookupMutation}
              showConnections={false}
            />
          </TabsContent>
          <TabsContent value="logs" className="mt-6">
            <GatewayLogsTab
              fwLogs={fwLogs}
              fwLogLoading={fwLogLoading || fwLogFetching}
              sysLogs={sysLogs}
              sysLogLoading={sysLogLoading || sysLogFetching}
              logColumns={logColumns}
              onRetryFirewallLogs={() => { void refetchFirewallLogs(); }}
              onRetrySystemLogs={() => { void refetchSystemLogs(); }}
            />
          </TabsContent>
          <TabsContent value="sync" className="mt-6">
            <GatewaySyncTab
              syncLogs={syncLogs}
              syncLogsLoading={syncLogsLoading}
              syncLogColumns={syncLogColumns}
              onSync={() => syncMutation.mutate()}
              isSyncing={syncMutation.isPending}
            />
          </TabsContent>
        </Tabs>
      </div>
    );
  }

  // ─── OpenWrt render path ──────────────────────────────────────────
  // OpenWrt uses ubus/UCI rather than the pfSense domain model, so
  // we render a dedicated tab here (with its own internal sub-tabs
  // for Overview / Interfaces / Firewall / Port Forwards / DHCP /
  // ARP) and return before the pfSense JSX below.
  if (gw.vendor === 'openwrt') {
    const owrtVendorLabel = vendorLabels[gw.vendor] || gw.vendor;
    return (
      <div className="space-y-6">
        <PageHeader
          icon={Server}
          title={gw.name}
          subtitle={`${t('GatewayDetailPage.header.subtitle', { vendor: owrtVendorLabel, host: gw.host, port: gw.port })}${siteName ? ` · ${siteName}` : ''}`}
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <Button asChild variant="outline" size="sm"><Link to="/firewall/gateways">
                <ArrowLeft className="h-4 w-4 mr-2" /> {t('GatewayDetailPage.actions.back')}
              </Link></Button>
              <PendingChangesBadge
                vendor={gw.vendor}
                gatewayId={id!}
                open={pendingDrawerOpen}
                onOpenChange={setPendingDrawerOpen}
              />
              {mayExportConfig && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => { void configDownload.download(); }}
                  disabled={configDownload.isDownloading}
                  aria-busy={configDownload.isDownloading}
                >
                  {t('GatewaySystemTab.actions.downloadConfig')}
                </Button>
              )}
              <Button
                variant="outline"
                size="sm"
                onClick={() => syncMutation.mutate()}
                disabled={!mayWrite || syncMutation.isPending}
              >
                {syncMutation.isPending ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <RefreshCw className="h-4 w-4 mr-1" />
                )}
                {t('GatewayDetailPage.actions.sync')}
              </Button>
            </div>
          }
        />
        <ViewOnlyNote show={viewOnly} />
        {syncProblem}

        <StatsGrid
          columns={3}
          stats={[
            {
              title: t('GatewayDetailPage.stats.status'),
              value:
                online === true
                  ? t('GatewayDetailPage.stats.online')
                  : online === false
                    ? t('GatewayDetailPage.stats.offline')
                    : t('GatewayDetailPage.stats.unknown'),
              icon: online ? Wifi : WifiOff,
              variant:
                online === true
                  ? 'success'
                  : online === false
                    ? 'destructive'
                    : 'default',
            },
            {
              title: t('GatewayDetailPage.stats.version'),
              value: gw.detected_version || '-',
              icon: Settings,
              variant: 'primary',
              description: gw.detected_hostname || undefined,
            },
            {
              title: t('GatewayDetailPage.stats.lastSync'),
              value: gw.last_sync_at
                ? formatDateTime(new Date(gw.last_sync_at), 'date')
                : t('GatewayDetailPage.stats.never'),
              icon: Clock,
              variant: gw.sync_status === 'failed' ? 'destructive' : 'primary',
              description: gw.sync_status ? statusText(t, gw.sync_status) : undefined,
            },
          ]}
        />

        <StaleReadBanner show={gwError} updatedAt={gwUpdatedAt} onRetry={() => void refetchGw()} />
        <GatewayReadProblems gatewayId={id!} />
        <LiveReadStatus deviceId={id} />
        <OpenWrtTab controllerId={id!} />
        <PendingChangesDrawer
          open={pendingDrawerOpen}
          onOpenChange={setPendingDrawerOpen}
          vendor={gw.vendor}
          gatewayId={id!}
          gatewayName={gw.name}
        />
      </div>
    );
  }

  const vendorLabel = vendorLabels[gw.vendor] || gw.vendor;
  const liveStatus = statusData?.data;
  const deviceSummary = deviceSummaryLoading || deviceSummaryError ? {} : deviceSummaryData?.data?.summary ?? {};
  const firmwareLoading = firmwarePending || firmwareFetching;
  const healthLoading = awaited('health', { isPending: healthPending, isFetching: healthFetching, isError: healthError });
  const firmware = firmwareLoading || firmwareError ? {} : firmwareData?.data?.firmware ?? {};
  const gwHealth = healthLoading || healthError ? [] : healthData?.data?.gateways ?? [];
  const rules = rulesData?.data?.rules ?? [];
  const natRules = natData?.data?.rules ?? [];
  const portForwards = portFwdData?.data?.port_forwards ?? [];
  const vpn = vpnData?.data;
  const wgServers = wireguardData?.data?.servers ?? [];
  const wgPeers = wireguardData?.data?.peers ?? [];
  const ovpnInstances = openvpnData?.data?.instances ?? [];
  const ovpnSessions = openvpnData?.data?.sessions ?? [];
  const ipsecPhase1 = ipsecData?.data?.phase1 ?? [];
  const ipsecPhase2 = ipsecData?.data?.phase2 ?? [];
  const interfaces = interfacesData?.data?.interfaces ?? [];
  const dhcpLeases = dhcpData?.data?.leases ?? [];
  const dhcpStatic = dhcpStaticData?.data?.static_mappings ?? [];
  const dnsOverrides = dnsOverridesData?.data?.overrides ?? [];
  const dnsDomainOverrides = dnsDomainData?.data?.domain_overrides ?? [];
  const aliases = aliasesData?.data?.aliases ?? [];
  const staticRoutes = staticRoutesData?.data?.routes ?? [];
  const routingTable = routingTableData?.data?.routing_table ?? [];
  const idsSettings = idsSettingsData?.data ?? {};
  const idsAlerts = idsAlertsData?.data?.alerts ?? [];
  const shaperPipes = shaperPipesData?.data?.pipes ?? [];
  const shaperQueues = shaperQueuesData?.data?.queues ?? [];
  const shaperRules = shaperRulesData?.data?.rules ?? [];

  // ─── Column definitions ───────────────────────────────────────────

  // ─── Deep integration columns ─────────────────────────────────────


  // ─── Render ───────────────────────────────────────────────────────

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        icon={Server}
        title={gw.name}
        subtitle={`${t('GatewayDetailPage.header.subtitle', { vendor: vendorLabel, host: gw.host, port: gw.port })}${siteName ? ` · ${siteName}` : ''}`}
        actions={
          <div className="flex items-center gap-2">
            <Button asChild variant="outline" size="sm"><Link to="/firewall/gateways">
              <ArrowLeft className="h-4 w-4 mr-2" /> {t('GatewayDetailPage.actions.back')}
            </Link></Button>
            <PendingChangesBadge
              vendor={gw.vendor}
              gatewayId={id!}
              open={pendingDrawerOpen}
              onOpenChange={setPendingDrawerOpen}
            />
            <Button
              variant="outline"
              size="sm"
              onClick={() => testMutation.mutate()}
              disabled={!mayTest || testMutation.isPending}
            >
              {testMutation.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Zap className="h-4 w-4 mr-1" />}
              {t('GatewayDetailPage.actions.test')}
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => syncMutation.mutate()}
              disabled={!mayWrite || syncMutation.isPending}
            >
              {syncMutation.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4 mr-1" />}
              {t('GatewayDetailPage.actions.sync')}
            </Button>
            <Button
              variant="destructive"
              size="sm"
              disabled={!mayAdmin}
              onClick={() => setShowRebootDialog(true)}
            >
              <Power className="h-4 w-4 mr-1" /> {t('GatewayDetailPage.actions.reboot')}
            </Button>
          </div>
        }
      />
      <ViewOnlyNote show={viewOnly} />
      {!viewOnly && !mayAdmin && (
        <p className="text-sm text-muted-foreground">{t('GatewayDetailPage.roleNotes.reboot')}</p>
      )}
      {syncProblem}
      <StaleReadBanner show={gwError} updatedAt={gwUpdatedAt} onRetry={() => void refetchGw()} />
      <PendingChangesDrawer
        open={pendingDrawerOpen}
        onOpenChange={setPendingDrawerOpen}
        vendor={gw.vendor}
        gatewayId={id!}
        gatewayName={gw.name}
      />

      <GatewayReadProblems gatewayId={id!} />

      {/* Quick stats */}
      <StatsGrid
        columns={3}
        stats={[
          {
            title: t('GatewayDetailPage.stats.status'),
            value: online === true ? t('GatewayDetailPage.stats.online') : online === false ? t('GatewayDetailPage.stats.offline') : t('GatewayDetailPage.stats.unknown'),
            icon: online ? Wifi : WifiOff,
            variant: online === true ? 'success' : online === false ? 'destructive' : 'default',
          },
          {
            title: t('GatewayDetailPage.stats.version'),
            // The live read failed or is still loading: show the version
            // stored at the last sync, marked as stored, rather than "-".
            value:
              firmware.current_version || firmware.product_version || firmware.version
              || (gw.detected_version ? t('GatewayDetailPage.stats.storedVersion', { version: gw.detected_version }) : '-'),
            icon: Settings,
            variant: 'primary',
            description: gw.detected_hostname || deviceSummary.hostname || undefined,
          },
          {
            title: t('GatewayDetailPage.stats.lastSync'),
            value: gw.last_sync_at ? formatDateTime(new Date(gw.last_sync_at), 'date') : t('GatewayDetailPage.stats.never'),
            icon: Clock,
            variant: gw.sync_status === 'failed' ? 'destructive' : 'primary',
            description: gw.sync_status ? statusText(t, gw.sync_status) : undefined,
          },
        ]}
      />

      {/* Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="overview" data-testid="tab-overview" onClick={tabClick('overview')}>{t('GatewayDetailPage.tabs.overview')}</TabsTrigger>
          <TabsTrigger value="rules" data-testid="tab-rules" onClick={tabClick('rules')}>{t('GatewayDetailPage.tabs.firewallRules')}</TabsTrigger>
          <TabsTrigger value="nat" data-testid="tab-nat" onClick={tabClick('nat')}>{t('GatewayDetailPage.tabs.natPortFwd')}</TabsTrigger>
          <TabsTrigger value="vpn" data-testid="tab-vpn" onClick={tabClick('vpn')}>{t('GatewayDetailPage.tabs.vpn')}</TabsTrigger>
          <TabsTrigger value="interfaces" data-testid="tab-interfaces" onClick={tabClick('interfaces')}>{t('GatewayDetailPage.tabs.interfaces')}</TabsTrigger>
          <TabsTrigger value="dhcp" data-testid="tab-dhcp" onClick={tabClick('dhcp')}>{t('GatewayDetailPage.tabs.dhcp')}</TabsTrigger>
          <TabsTrigger value="dns" data-testid="tab-dns" onClick={tabClick('dns')}>{t('GatewayDetailPage.tabs.dns')}</TabsTrigger>
          <TabsTrigger value="aliases" data-testid="tab-aliases" onClick={tabClick('aliases')}>{t('GatewayDetailPage.tabs.aliases')}</TabsTrigger>
          <TabsTrigger value="routing" data-testid="tab-routing" onClick={tabClick('routing')}>{t('GatewayDetailPage.tabs.routingArp')}</TabsTrigger>
          <TabsTrigger value="ids" data-testid="tab-ids" onClick={tabClick('ids')}>{t('GatewayDetailPage.tabs.idsIps')}</TabsTrigger>
          <TabsTrigger value="shaper" data-testid="tab-shaper" onClick={tabClick('shaper')}>{t('GatewayDetailPage.tabs.trafficShaper')}</TabsTrigger>
          <TabsTrigger value="services" data-testid="tab-services" onClick={tabClick('services')}>{t('GatewayDetailPage.tabs.services')}</TabsTrigger>
          <TabsTrigger value="backups" data-testid="tab-backups" onClick={tabClick('backups')}>{t('GatewayDetailPage.tabs.backups')}</TabsTrigger>
          <TabsTrigger value="system" data-testid="tab-system" onClick={tabClick('system')}>{t('GatewayDetailPage.tabs.system')}</TabsTrigger>
          <TabsTrigger value="monitoring" data-testid="tab-monitoring" onClick={tabClick('monitoring')}>{t('GatewayDetailPage.tabs.monitoring')}</TabsTrigger>
          <TabsTrigger value="diagnostics" data-testid="tab-diagnostics" onClick={tabClick('diagnostics')}>{t('GatewayDetailPage.tabs.diagnostics')}</TabsTrigger>
          <TabsTrigger value="logs" data-testid="tab-logs" onClick={tabClick('logs')}>{t('GatewayDetailPage.tabs.logs')}</TabsTrigger>
          <TabsTrigger value="sync" data-testid="tab-sync" onClick={tabClick('sync')}>{t('GatewayDetailPage.tabs.syncLog')}</TabsTrigger>
        </TabsList>
        <LiveReadStatus deviceId={id} className="mt-3" />

        {/* ─── Overview Tab ─────────────────────────────────────────── */}
        <TabsContent value="overview" className="mt-6 space-y-6">
          {(deviceSummaryLoading || deviceSummaryError) && <Card><CardHeader><CardTitle>{t('GatewayLiveRead.summary')}</CardTitle></CardHeader><GatewayLiveReadNotice loading={deviceSummaryLoading} busy={isDeviceBusyError(deviceSummaryFailure)} read="device-summary" onRetry={() => { void retryDeviceSummary(); }} /></Card>}
          <GatewayOverviewTab
            gw={gw}
            vendorLabel={vendorLabel}
            deviceSummary={deviceSummary}
            firmware={firmware}
            firmwareLoading={firmwareLoading}
            firmwareError={firmwareError}
            firmwareBusy={isDeviceBusyError(firmwareFailure)}
            onRetryFirmware={() => { void retryFirmware(); }}
            gwHealth={gwHealth}
            healthLoading={healthLoading}
            healthError={healthError}
            healthBusy={isDeviceBusyError(healthFailure)}
            onRetryHealth={() => { void retryHealth(); }}
            liveStatus={liveStatus}
          />
        </TabsContent>

        {/* ─── Firewall Rules Tab ───────────────────────────────────── */}
        <TabsContent value="rules" className="mt-6">
          <GatewayRulesTab
            rules={rules}
            total={rulesData?.data?.total}
            rulesLoading={rulesLoading}
            vendor={gw.vendor}
            vendorLabel={vendorLabel}
            onAddRule={() => { setEditingRule(null); setShowRuleForm(true); }}
            onEditRule={(rule, vid) => { setEditingRule({ rule, vid }); setShowRuleForm(true); }}
            onDeleteRule={(r, vid) => openDelete(t('GatewayDetailPage.resources.firewallRule'), ruleName(t, r), (_, answer) => gatewayApi.deleteVendorRule(id!, vid, answer), ['firewall-rules'])}
          />
        </TabsContent>

        {/* ─── NAT / Port Forwards Tab ──────────────────────────────── */}
        <TabsContent value="nat" className="mt-6 space-y-6">
          <GatewayNatTab
            natRules={natRules}
            natLoading={natLoading}
            portForwards={portForwards}
            portFwdLoading={portFwdLoading}
            oneToOneNatData={oneToOneNatData}
            oneToOneNatLoading={oneToOneNatLoading}
            onAddSourceNat={ifGatewayCan(gw?.vendor, 'sourceNat', () => { setEditingSnat(null); setShowSnatForm(true); })}
            onEditNatRule={gw?.vendor === 'opnsense' ? (r) => { setEditingSnat(r); setShowSnatForm(true); } : undefined}
            onAddPortForward={() => { setEditingPortFwd(null); setShowPortFwdForm(true); }}
            onEditPortForward={(r) => { setEditingPortFwd(r); setShowPortFwdForm(true); }}
            onDeleteNatRule={ifGatewayCan(gw?.vendor, 'sourceNat', (r, vid) => openDelete(t('GatewayDetailPage.resources.natRule'), natRuleName(t, r), (confirmed) => gatewayApi.deleteSourceNATRule(id!, vid, confirmed), ['nat-rules']))}
            onDeletePortForward={(r, vid) => openDelete(t('GatewayDetailPage.resources.portForward'), portForwardName(t, r), () => gatewayApi.deletePortForward(id!, vid), ['port-forwards'])}
          />
        </TabsContent>

        {/* ─── VPN Tab (WireGuard + OpenVPN + IPsec) ────────────────── */}
        <TabsContent value="vpn" className="mt-6 space-y-6">
          <GatewayVpnTab
            wgServers={wgServers}
            wgPeers={wgPeers}
            wgLoading={wgLoading}
            wgHandshakesData={wgHandshakesData}
            onAddWgServer={() => { setEditingWgServer(null); setShowWgServerForm(true); }}
            onAddWgPeer={() => { setEditingWgPeer(null); setShowWgPeerForm(true); }}
            onEditWgServer={gw?.vendor === 'opnsense' || gw?.vendor === 'pfsense' ? (r) => { setEditingWgServer(r); setShowWgServerForm(true); } : undefined}
            onEditWgPeer={gw?.vendor === 'opnsense' || gw?.vendor === 'pfsense' ? (r) => { setEditingWgPeer(r); setShowWgPeerForm(true); } : undefined}
            onDeleteWgServer={(r, vid) => openDelete(t('GatewayDetailPage.resources.wireguardServer'), r.name || vid, (confirmed) => gatewayApi.deleteWireGuardServer(id!, vid, confirmed), ['wireguard', 'wg-handshakes'])}
            onDeleteWgPeer={(r, vid) => openDelete(t('GatewayDetailPage.resources.wireguardPeer'), r.name || vid, (confirmed) => gatewayApi.deleteWireGuardPeer(id!, vid, confirmed), ['wireguard', 'wg-handshakes'])}
            ovpnInstances={ovpnInstances}
            ovpnSessions={ovpnSessions}
            ovpnLoading={ovpnLoading}
            onAddOvpn={() => { setEditingOvpn(null); setShowOvpnForm(true); }}
            onEditOvpnInstance={gw?.vendor === 'opnsense' || gw?.vendor === 'pfsense' ? (inst) => { setEditingOvpn(inst); setShowOvpnForm(true); } : undefined}
            onDeleteOvpnInstance={(inst) => openDelete(t('GatewayDetailPage.resources.openvpnInstance'), inst.description || inst.name || String(inst.uuid || inst.id), (confirmed) => gatewayApi.deleteOpenVPNInstance(id!, inst.uuid || inst.id, confirmed), ['openvpn'])}
            onKillOvpnSession={(s) => writeOp(() => gatewayApi.killOpenVPNSession(id!, s.id || s.common_name), t('GatewayDetailPage.success.sessionKilled'), ['openvpn'])}
            ipsecPhase1={ipsecPhase1}
            ipsecPhase2={ipsecPhase2}
            ipsecLoading={ipsecLoading}
            ipsecStatusData={ipsecStatusData}
            onApplyIpsec={ifGatewayCan(gw?.vendor, 'ipsecApply', () => writeOp((confirmed) => gatewayApi.applyIPsecChanges(id!, confirmed), t('GatewayDetailPage.success.ipsecApplied'), ['ipsec', 'ipsec-status']))}
            onConnectIpsec={(vid) => writeOp(() => gatewayApi.connectIPsecTunnel(id!, vid), t('GatewayDetailPage.success.tunnelConnecting'), ['ipsec', 'ipsec-status'])}
            onDisconnectIpsec={(vid) => writeOp(() => gatewayApi.disconnectIPsecTunnel(id!, vid), t('GatewayDetailPage.success.tunnelDisconnecting'), ['ipsec', 'ipsec-status'])}
            tailscaleData={tailscaleData}
            tailscaleLoading={tailscaleLoading}
            tailscaleError={tailscaleError}
            onRetryTailscale={() => { void retryTailscale(); }}
            netbirdData={netbirdData}
            netbirdLoading={netbirdLoading}
            netbirdError={netbirdError}
            onRetryNetbird={() => { void retryNetbird(); }}
            vpn={vpn}
            vpnLoading={vpnLoading}
            vpnError={vpnError}
            onRetryVpn={() => { void retryVpn(); }}
          />
        </TabsContent>

        {/* ─── Interfaces Tab ───────────────────────────────────────── */}
        <TabsContent value="interfaces" className="mt-6 space-y-6">
          <GatewayInterfacesTab
            interfaces={interfaces}
            interfacesLoading={interfacesLoading}
            vlanDevicesData={vlanDevicesData}
            vlanDevicesLoading={vlanDevicesLoading}
            laggDevicesData={laggDevicesData}
            laggDevicesLoading={laggDevicesLoading}
            virtualIpsData={virtualIpsData}
            virtualIpsLoading={virtualIpsLoading}
            vipData={vipData}
            vipLoading={vipLoading}
            ndpData={ndpData}
            ndpLoading={ndpLoading}
            bridgesData={bridgesData}
            bridgesLoading={bridgesLoading}
            onFlushArp={ifGatewayCan(gw?.vendor, 'flushArp', () => writeOp(() => gatewayApi.flushARPTable(id!), t('GatewayDetailPage.success.arpFlushed'), ['arp']))}
          />
        </TabsContent>

        {/* ─── DHCP Tab ─────────────────────────────────────────────── */}
        <TabsContent value="dhcp" className="mt-6 space-y-6">
          <GatewayDhcpTab
            dhcpLeases={dhcpLeases}
            dhcpLoading={dhcpLoading}
            dhcpStatic={dhcpStatic}
            dhcpStaticLoading={dhcpStaticLoading}
            keaSubnetsData={keaSubnetsData}
            keaSubnetsLoading={keaSubnetsLoading}
            keaLeasesData={keaLeasesData}
            keaLeasesLoading={keaLeasesLoading}
            keaReservationsData={keaReservationsData}
            keaReservationsLoading={keaReservationsLoading}
            keaV6SubnetsData={keaV6SubnetsData}
            keaV6SubnetsLoading={keaV6SubnetsLoading}
            dhcpRelayData={dhcpRelayData}
            dhcpRelayLoading={dhcpRelayLoading}
            onAddStatic={() => { setEditingDhcpStatic(null); setShowDhcpStaticForm(true); }}
            onEditStatic={(r) => { setEditingDhcpStatic(r); setShowDhcpStaticForm(true); }}
            onDeleteStatic={(r, vid) => openDelete(t('GatewayDetailPage.resources.staticMapping'), reservationName(r) || vid, (confirmed) => gatewayApi.deleteDHCPStaticMapping(id!, vid, confirmed), ['dhcp-static'])}
          />
        </TabsContent>

        {/* ─── DNS Tab ──────────────────────────────────────────────── */}
        <TabsContent value="dns" className="mt-6 space-y-6">
          <GatewayDnsTab
            unboundStatusData={unboundStatusData}
            dnsOverrides={dnsOverrides}
            dnsOvLoading={dnsOvLoading}
            dnsDomainOverrides={dnsDomainOverrides}
            dnsDomLoading={dnsDomLoading}
            dyndnsData={dyndnsData}
            dyndnsLoading={dyndnsLoading}
            onAddOverride={() => { setEditingDns(null); setShowDnsForm(true); }}
            onEditOverride={(r) => { setEditingDns(r); setShowDnsForm(true); }}
            onDeleteOverride={(r, vid) => openDelete(t('GatewayDetailPage.resources.dnsOverride'), hostOverrideName(r) || vid, () => gatewayApi.deleteDNSOverride(id!, vid), ['dns-overrides'])}
            onAddDomain={() => { setEditingDnsDomain(null); setShowDnsDomainForm(true); }}
            onEditDomain={(r) => { setEditingDnsDomain(r); setShowDnsDomainForm(true); }}
            onDeleteDomain={(r, vid) => openDelete(t('GatewayDetailPage.resources.domainOverride'), r.domain || vid, () => gatewayApi.deleteDNSDomainOverride(id!, vid), ['dns-domain-overrides'])}
          />
        </TabsContent>

        {/* ─── Aliases Tab ──────────────────────────────────────────── */}
        <TabsContent value="aliases" className="mt-6">
          <GatewayAliasesTab
            vendor={gw.vendor}
            aliases={aliases}
            aliasesLoading={aliasesLoading}
            onAddAlias={() => { setEditingAlias(null); setShowAliasForm(true); }}
            onEditAlias={(r) => { setEditingAlias(r); setShowAliasForm(true); }}
            onDeleteAlias={(r, vid) => openDelete(t('GatewayDetailPage.resources.alias'), r.name || vid, (_, answer) => gatewayApi.deleteAlias(id!, vid, answer), ['aliases'])}
          />
        </TabsContent>

        {/* ─── Routing / ARP Tab ────────────────────────────────────── */}
        <TabsContent value="routing" className="mt-6 space-y-6">
          <GatewayRoutingTab
            staticRoutes={staticRoutes}
            routesLoading={routesLoading}
            routingTable={routingTable}
            rtLoading={rtLoading}
            arpEntries={arpEntries}
            arpLoading={arpLoading}
            onAddRoute={() => { setEditingRoute(null); setShowRouteForm(true); }}
            onEditRoute={gw?.vendor === 'opnsense' || gw?.vendor === 'pfsense' ? (r) => { setEditingRoute(r); setShowRouteForm(true); } : undefined}
            onDeleteRoute={(r, vid) => openDelete(t('GatewayDetailPage.resources.staticRoute'), r.network || vid, (confirmed) => gatewayApi.deleteStaticRoute(id!, vid, confirmed), ['static-routes', 'routing-table'])}
          />
        </TabsContent>

        {/* ─── IDS / IPS Tab ────────────────────────────────────────── */}
        <TabsContent value="ids" className="mt-6 space-y-6">
          <GatewayIdsTab
            idsStatusData={idsStatusData}
            idsSettings={idsSettings}
            idsAlerts={idsAlerts}
            idsAlertsCount={idsAlertsData?.data?.count}
            idsAlertsTruncated={idsAlertsData?.data?.truncated}
            idsAlertsLoading={idsAlertsLoading}
            idsRulesetsData={idsRulesetsData}
            idsRulesData={idsRulesData}
            idsRulesLoading={idsRulesLoading}
            crowdsecData={crowdsecData}
            crowdsecLoading={crowdsecLoading}
            crowdsecError={crowdsecError}
            onRetryCrowdsec={() => { void retryCrowdsec(); }}
            onControl={ifGatewayCan(gw?.vendor, 'ids', (action: IdsAction) => {
              const msgMap: Record<string, string> = {
                start: t('GatewayDetailPage.success.idsStarted'),
                stop: t('GatewayDetailPage.success.idsStopped'),
                restart: t('GatewayDetailPage.success.idsRestarted'),
                'update-rules': t('GatewayDetailPage.success.idsRulesUpdated'),
              };
              const keys = action === 'update-rules' ? ['ids-rulesets', 'ids-rules'] : ['ids-status'];
              writeOp(() => gatewayApi.controlIDS(id!, { action }), msgMap[action], keys);
            })}
            onEditSettings={ifGatewayCan(gw?.vendor, 'ids', () => setShowIdsSettings(true))}
            onClearAlerts={ifGatewayCan(gw?.vendor, 'ids', () => writeOp(() => gatewayApi.dropIDSAlertLog(id!), t('GatewayDetailPage.success.alertLogCleared'), ['ids-alerts']))}
            onToggleRule={ifGatewayCan(gw?.vendor, 'ids', (sid, enabled) => writeOp(() => gatewayApi.toggleIDSRule(id!, sid, enabled), t('GatewayDetailPage.success.ruleToggled'), ['ids-rules']))}
          />
        </TabsContent>

        {/* ─── Traffic Shaper Tab ───────────────────────────────────── */}
        <TabsContent value="shaper" className="mt-6 space-y-6">
          <GatewayShaperTab
            shaperPipes={shaperPipes}
            shaperLoading={shaperLoading}
            shaperQueues={shaperQueues}
            shaperRules={shaperRules}
            onAddPipe={ifGatewayCan(gw?.vendor, 'shaper', () => { setEditingShaper(null); setShowPipeForm(true); })}
            onEditPipe={gw?.vendor === 'opnsense' ? (r) => { setEditingShaper(r); setShowPipeForm(true); } : undefined}
            onEditQueue={gw?.vendor === 'opnsense' ? (r) => { setEditingShaper(r); setShowQueueForm(true); } : undefined}
            onEditRule={gw?.vendor === 'opnsense' ? (r) => { setEditingShaper(r); setShowShaperRuleForm(true); } : undefined}
            onDeletePipe={ifGatewayCan(gw?.vendor, 'shaper', (r, vid) => openDelete(t('GatewayDetailPage.resources.shaperPipe'), r.description || vid, () => gatewayApi.deleteShaperPipe(id!, vid), ['shaper-pipes']))}
            onAddQueue={ifGatewayCan(gw?.vendor, 'shaper', () => { setEditingShaper(null); setShowQueueForm(true); })}
            onDeleteQueue={ifGatewayCan(gw?.vendor, 'shaper', (r, vid) => openDelete(t('GatewayDetailPage.resources.queue'), r.description || vid, () => gatewayApi.deleteShaperQueue(id!, vid), ['shaper-queues']))}
            onAddRule={ifGatewayCan(gw?.vendor, 'shaper', () => { setEditingShaper(null); setShowShaperRuleForm(true); })}
            onDeleteRule={ifGatewayCan(gw?.vendor, 'shaper', (r: any, vid: string) => openDelete(t('GatewayDetailPage.resources.rule'), r.description || vid, () => gatewayApi.deleteShaperRule(id!, vid), ['shaper-rules']))}
          />
        </TabsContent>

        {/* ─── Services Tab · extracted to GatewayServicesTab ─── */}
        <TabsContent value="services" className="mt-6 space-y-6">
          <GatewayServicesTab
            vendorLabel={vendorLabel}
            haproxyData={haproxyData}
            haproxyLoading={haproxyLoading}
            haproxyError={haproxyError}
            onRetryHaproxy={() => { void retryHaproxy(); }}
            captivePortalData={captivePortalData}
            captiveSessionsData={captiveSessionsData}
            captiveSessionsLoading={captiveSessionsLoading}
            captiveSessionsError={captiveSessionsError}
            onRetryCaptiveSessions={() => { void retryCaptiveSessions(); }}
            captivePortalLoading={captivePortalLoading}
            services={services}
            servicesLoading={servicesLoading}
            onServiceAction={(serviceName, action) =>
              serviceControlMutation.mutate({ serviceName, action })
            }
            serviceActionPending={serviceControlMutation.isPending}
            proxyData={proxyData}
            proxyLoading={proxyLoading}
            proxyError={proxyError}
            onRetryProxy={() => { void retryProxy(); }}
            proxyBlacklistsData={proxyBlacklistsData}
            proxyBlacklistsLoading={proxyBlacklistsLoading}
          />
        </TabsContent>

        {/* ─── Backups Tab ──────────────────────────────────────────── */}
        <TabsContent value="backups" className="mt-6 space-y-6">
          <GatewayBackupsTab
            backups={backups}
            backupsLoading={backupsLoading || backupsFetching}
            onRetryBackups={() => { void refetchBackups(); }}
            onRevertBackup={(filename) => writeOp(() => gatewayApi.revertBackup(id!, filename), t('GatewayDetailPage.success.backupReverted'), ['backups'])}
            onDeleteBackup={(filename) => {
              if (backups && !backupsLoading && !backupsFetching && backups.some((backup) => backup.filename === filename)) {
                openDelete(t('GatewayDetailPage.resources.backup'), filename, () => gatewayApi.deleteBackup(id!, filename), ['backups'], backups);
              }
            }}
            onDownloadConfig={ifGatewayCan(gw?.vendor, 'configDownload', () => { void configDownload.download(); })}
            isDownloadingConfig={configDownload.isDownloading}
            configDiffData={configDiffData}
            configDiffLoading={configDiffPending || configDiffFetching}
            configDiffError={configDiffError}
            onRetryConfigDiff={() => { void refetchConfigDiff(); }}
          />
        </TabsContent>

        {/* ─── Diagnostics Tab ──────────────────────────────────────── */}
        <TabsContent value="diagnostics" className="mt-6 space-y-6">
          <GatewayDiagnosticsTab
            ping={pingMutation}
            traceroute={ifGatewayCan(gw?.vendor, 'traceroute', traceMutation)}
            dnsLookup={ifGatewayCan(gw?.vendor, 'dnsLookup', dnsLookupMutation)}
            connectionsData={connectionsData}
            connectionsLoading={connectionsLoading}
          />
        </TabsContent>

        {/* ─── Logs Tab ─────────────────────────────────────────────── */}
        <TabsContent value="logs" className="mt-6">
          <GatewayLogsTab
            fwLogs={fwLogs}
            fwLogLoading={fwLogLoading || fwLogFetching}
            sysLogs={sysLogs}
            sysLogLoading={sysLogLoading || sysLogFetching}
            logColumns={logColumns}
            onRetryFirewallLogs={() => { void refetchFirewallLogs(); }}
            onRetrySystemLogs={() => { void refetchSystemLogs(); }}
          />
        </TabsContent>

        {/* ─── Sync Log Tab ─────────────────────────────────────────── */}
        <TabsContent value="sync" className="mt-6">
          <GatewaySyncTab
            syncLogs={syncLogs}
            syncLogsLoading={syncLogsLoading}
            syncLogColumns={syncLogColumns}
            onSync={() => syncMutation.mutate()}
            isSyncing={syncMutation.isPending}
          />
        </TabsContent>

        {/* ─── System Tab · extracted to GatewaySystemTab ─── */}
        <TabsContent value="system" className="mt-6 space-y-6">
          <GatewaySystemTab
            gatewayId={id!}
            packagesData={packagesData}
            packagesLoading={packagesLoading}
            changelogData={gw?.vendor === 'opnsense' ? changelogData : undefined}
            showChangelog={gw?.vendor === 'opnsense'}
            pluginsData={pluginsData}
            cronData={cronData}
            cronLoading={cronLoading}
            trustData={trustData}
            trustLoading={trustPending || trustFetching}
            trustError={trustError}
            onRetryTrust={() => { void refetchTrust(); }}
            acmeData={acmeData}
            acmeLoading={acmePending || acmeFetching}
            acmeError={acmeError}
            onRetryAcme={() => { void refetchAcme(); }}
            syslogData={syslogData}
            syslogLoading={syslogLoading}
            haStatusData={haStatusData}
            haStatusLoading={haStatusLoading}
            certExpiryData={certExpiryData}
            certExpiryLoading={certExpiryPending || certExpiryFetching}
            certExpiryError={certExpiryError}
            onRetryCertificateExpiry={() => { void refetchCertExpiry(); }}
            onCheckUpdates={ifGatewayCan(gw?.vendor, 'firmwareCheck', () => writeOp(() => gatewayApi.firmwareCheck(id!), t('GatewayDetailPage.success.firmwareCheckComplete'), ['firmware']))}
            onDownloadConfig={ifGatewayCan(gw?.vendor, 'configDownload', () => { void configDownload.download(); })}
            isDownloadingConfig={configDownload.isDownloading}
            onHaltGateway={() => writeOp((confirmed) => gatewayApi.haltGateway(id!, confirmed), t('GatewayDetailPage.success.gatewayHalted'), [])}
          />
        </TabsContent>

        {/* ─── Monitoring Tab · extracted to GatewayMonitoringTab ─── */}
        <TabsContent value="monitoring" className="mt-6 space-y-6">
          <GatewayMonitoringTab gatewayId={id || ''} isActive={activeTab === 'monitoring'} />
        </TabsContent>

      </Tabs>

      {/* Reboot Confirmation Dialog */}
      <AlertDialog open={showRebootDialog} onOpenChange={(o) => { if (!rebootMutation.isPending) setShowRebootDialog(o); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('GatewayDetailPage.rebootDialog.title')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('GatewayDetailPage.rebootDialog.intro')} <strong>{gw.name}</strong> {t('GatewayDetailPage.rebootDialog.target', { vendor: vendorLabel, host: gw.host })}
              {' '}{t('GatewayDetailPage.rebootDialog.warning')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('GatewayDetailPage.actions.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => rebootMutation.mutate()}
              disabled={rebootMutation.isPending}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {rebootMutation.isPending ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Power className="h-4 w-4 mr-2" />}
              {t('GatewayDetailPage.actions.rebootNow')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* ─── CRUD Dialogs ────────────────────────────────────────────── */}
      <DeleteResourceDialog
        open={deleteDialog.open && backupDeleteCurrent}
        onOpenChange={(o) => setDeleteDialog((p) => ({ ...p, open: o }))}
        gatewayId={id!}
        resourceLabel={deleteDialog.label}
        resourceName={deleteDialog.name}
        deleteFn={(confirmed, answer) => backupDeleteCurrent ? deleteDialog.fn(confirmed, answer) : Promise.reject(new Error('Backup inventory is no longer current'))}
        queryKeys={deleteDialog.keys}
      />
      <FirewallRuleFormDialog open={showRuleForm} onOpenChange={setShowRuleForm} gatewayId={id!} vendor={gw.vendor} rule={editingRule?.rule} vendorRuleId={editingRule?.vid} />
      <DNSOverrideFormDialog open={showDnsForm} onOpenChange={setShowDnsForm} gatewayId={id!} item={editingDns} />
      <DNSDomainOverrideFormDialog open={showDnsDomainForm} onOpenChange={setShowDnsDomainForm} gatewayId={id!} item={editingDnsDomain} />
      <DHCPStaticMappingFormDialog open={showDhcpStaticForm} onOpenChange={setShowDhcpStaticForm} gatewayId={id!} item={editingDhcpStatic} />
      <PortForwardFormDialog open={showPortFwdForm} onOpenChange={setShowPortFwdForm} gatewayId={id!} item={editingPortFwd} />
      <SourceNATFormDialog open={showSnatForm} onOpenChange={setShowSnatForm} gatewayId={id!} item={editingSnat} />
      <AliasFormDialog open={showAliasForm} onOpenChange={setShowAliasForm} gatewayId={id!} vendor={gw.vendor} item={editingAlias} />
      <WireGuardServerFormDialog open={showWgServerForm} onOpenChange={setShowWgServerForm} gatewayId={id!} item={editingWgServer} />
      <WireGuardPeerFormDialog open={showWgPeerForm} onOpenChange={setShowWgPeerForm} gatewayId={id!} item={editingWgPeer} />
      <OpenVPNInstanceFormDialog open={showOvpnForm} onOpenChange={setShowOvpnForm} gatewayId={id!} vendor={gw.vendor} item={editingOvpn} />
      <StaticRouteFormDialog open={showRouteForm} onOpenChange={setShowRouteForm} gatewayId={id!} item={editingRoute} gatewayNames={routeByName ? gwHealth.map((g: { name?: unknown }) => String(g.name)) : undefined} />
      <ShaperPipeFormDialog open={showPipeForm} onOpenChange={setShowPipeForm} gatewayId={id!} vendor={gw.vendor} item={showPipeForm ? editingShaper : null} />
      <ShaperQueueFormDialog open={showQueueForm} onOpenChange={setShowQueueForm} gatewayId={id!} pipes={shaperPipes} item={showQueueForm ? editingShaper : null} />
      <ShaperRuleFormDialog open={showShaperRuleForm} onOpenChange={setShowShaperRuleForm} gatewayId={id!} pipes={shaperPipes} queues={shaperQueues} item={showShaperRuleForm ? editingShaper : null} />
      <IDSSettingsFormDialog open={showIdsSettings} onOpenChange={setShowIdsSettings} gatewayId={id!} currentSettings={idsSettings} />
    </div>
  );
}
