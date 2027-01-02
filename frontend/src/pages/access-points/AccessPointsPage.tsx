/* eslint-disable @typescript-eslint/no-explicit-any */
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import React, { useState, useMemo, useEffect, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { fieldLabel, statusText, statusTone, keyLabel } from '@/lib/statusText';
import { useParams, useNavigate } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import { useToast } from '@/hooks/use-toast';
import {
  Wifi,
  Signal,
  RefreshCw,
  MoreVertical,
  Settings,
  Radio,
  Users,
  Locate,
  Edit,
  Trash2,
  ArrowUpCircle,
  Clock,
  Lightbulb,
  LightbulbOff,
  Globe,
  CheckCircle,
  WifiOff,
  Eye,
  Smartphone,
  RotateCw,
  Shield,
  BarChart3,
  ShieldAlert,
  Sliders,
  Satellite,
  ArrowLeft,
  type LucideIcon,
} from 'lucide-react';
import { PageHeader, PageToolbar } from '@/components/layout';
import { useMayWrite, useMayWriteAt, usePageSite, ViewOnlyNote } from '@/components/auth/writeAccess';
import { RightsNote } from '@/pages/network/RightsNote';
import { EmptyState, ErrorState, InlineErrorBanner, NoResultsState } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Download } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { SearchBar } from '@/components/ui/search-bar';
import { Badge } from '@/components/ui/badge';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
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
import { Switch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { Progress } from '@/components/ui/progress';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';

import { accessPointsApi } from '@/lib/api';
import { controllersApi } from '@/lib/api/controllers';
import { forgetDeviceLists } from '@/lib/api/deviceLists';
import { downloadCsv, escapeCell } from '@/lib/csv';
import type {
  AccessPointSummary,
  AccessPointDetail,
  APRadio,
  APClient,
} from '@/lib/api';
import { cn } from '@/lib/utils';
import { readControllerWrite } from '@/lib/api/controllerSync';
import { getApiErrorMessage, parseApiError, refusalOr } from '@/lib/api/errors';
import { formatDateTime } from '@/lib/formatLocale';
import { useConfigValueFormatter } from '@/lib/format-value';
import { formatSpan } from '@/lib/duration';

import { vendorLabel } from '@/components/ui/type-badge';
import { useRememberedState } from '@/hooks/useRememberedState';
import { formatMeasure, formatPercent } from '@/lib/number';
import { localDate } from '@/lib/localInput';
import { readAllPages } from '@/lib/api/readAllPages';
import { useMounted } from '@/hooks/use-mounted';

// ─── Helper Functions ────────────────────────────────────────────────────────

const formatUptime = (seconds: number) => {
  if (!seconds) return '-';
  return formatSpan(seconds);
};

/** A client's link rate, which the controller reports in kbps; "-" when it reports none. */
const formatLinkRate = (kbps: number | null | undefined) => {
  if (kbps != null && kbps >= 1_000_000) return formatMeasure(kbps / 1_000_000, 'Gbps');
  if (kbps != null && kbps >= 1000) return formatMeasure(kbps / 1000, 'Mbps');
  return formatMeasure(kbps, 'kbps');
};

const getStatusColor = (status: string) => {
  switch (status?.toLowerCase()) {
    case 'online': return 'bg-success';
    case 'offline': return 'bg-destructive';
    case 'adopting': return 'bg-warning';
    case 'provisioning': return 'bg-info';
    case 'degraded': return 'bg-degraded';
    default: return 'bg-muted-foreground';
  }
};

/**
 * Normalize any band identifier (human label, hyphenated `5g-2`, mixed case)
 * to the canonical Omada radio code the apply/channel-list path expects.
 * Producers historically emit inconsistent codes (e.g. `5g-2` vs `5g2`, or the
 * human label `2.4 GHz` from the list-summary fallback), so we canonicalize on
 * read before keying the channel dropdown or PATCHing `/radios/{band}`.
 */
const RADIO_BAND_ALIASES: Record<string, string> = {
  '2g': '2g',
  '2.4g': '2g',
  '2.4 ghz': '2g',
  '2.4ghz': '2g',
  '5g': '5g',
  '5 ghz': '5g',
  '5ghz': '5g',
  '5g2': '5g2',
  '5g-2': '5g2',
  '5g_2': '5g2',
  '5 ghz-2': '5g2',
  '5ghz-2': '5g2',
  '6g': '6g',
  '6 ghz': '6g',
  '6ghz': '6g',
};

const getCanonicalBand = (band: string): string =>
  RADIO_BAND_ALIASES[String(band ?? '').trim().toLowerCase()] ?? band;

// Selectable channels per canonical band (UNII / DFS sets common to Omada APs).
const RADIO_CHANNELS: Record<string, number[]> = {
  '2g': [1, 6, 11],
  '5g': [36, 40, 44, 48, 149, 153, 157, 161, 165],
  // Second 5 GHz radio, DFS/UNII-2 set distinct from the primary 5 GHz radio.
  '5g2': [52, 56, 60, 64, 100, 104, 108, 112, 116, 132, 136, 140],
  // 6 GHz UNII-5/6/7 PSC channels.
  '6g': [37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213],
};

const getBandLabel = (band: string) => {
  switch (getCanonicalBand(band)) {
    case '2g': return '2.4 GHz';
    case '5g': return '5 GHz';
    case '5g2': return '5 GHz-2';
    case '6g': return '6 GHz';
    default: return band;
  }
};

/** Omada's own codes for a channel width; the controller picks within a range. */
const OMADA_WIDTHS: Record<number, string> = {
  2: '20', 3: '40', 4: '20/40', 5: '80', 6: '20/40/80', 7: '160', 8: '20/40/80/160', 9: '240', 10: '320',
};

/** Below 20 it is not a width but a code of the Omada controller. */
const getChannelWidthLabel = (width: number | null | undefined) => {
  const mhz = width == null ? undefined : width < 20 ? OMADA_WIDTHS[width] : width;
  return mhz === undefined ? '-' : `${mhz} MHz`;
};

const getSecurityLabel = (security: number, t: TFunction) => {
  const map: Record<number, string> = {
    0: t('AccessPointsPage.ssids.securityOpen'),
    1: 'WEP',
    2: 'WPA',
    3: 'WPA2/WPA3',
    4: 'WPA3',
    5: 'WPA2 Enterprise',
    6: 'WPA3 Enterprise',
  };
  return map[security] || t('AccessPointsPage.common.unknown');
};

const getBandIcon = (band: string): LucideIcon => {
  switch (getCanonicalBand(band)) {
    case '2g':
      return Radio;
    case '5g':
    case '5g2':
      return Wifi;
    case '6g':
      return Satellite;
    default:
      return Signal;
  }
};

/** Inline band icon for use alongside band labels (h-3.5 with right margin for label spacing). */
function BandIcon({ band, className }: { band: string; className?: string }) {
  const Icon = getBandIcon(band);
  return <Icon className={className ?? 'inline h-3.5 w-3.5 mr-1'} aria-hidden="true" />;
}

/** A read of the controller that failed. One it does not offer (HTTP 501) is no failure: no retry, it answers the same. */
/** The values the radios reported. One that a controller did not report is null, and that is not 0. */
const reported = (rows: any[], key: string) => rows.map((d) => d[key]).filter((v): v is number => typeof v === 'number');
const reportedMean = (rows: any[], key: string) => {
  const seen = reported(rows, key);
  return seen.length > 0 ? Math.round(seen.reduce((sum, v) => sum + v, 0) / seen.length) : null;
};
const percentOrDash = (value: number | null | undefined) => (value == null ? '-' : formatPercent(value));
/** The colour of a load: above `high` red, above `mid` amber, none for a value nobody reported. */
const loadTone = (value: number | null | undefined, mid: number, high: number, low = '') =>
  value == null ? 'text-muted-foreground' : value > high ? 'text-destructive' : value > mid ? 'text-warning' : low;

function ControllerReadError({ error, message, onRetry }: { error: unknown; message: string; onRetry: () => void }) {
  const { t } = useTranslation('accessPoints');
  if (parseApiError(error).status !== 501) return <ErrorState message={refusalOr(error, message)} onRetry={onRetry} />;
  return (
    <Card>
      <CardContent noOffset className="py-8 text-center text-muted-foreground">
        {t('AccessPointsPage.common.notServed')}
      </CardContent>
    </Card>
  );
}

// ─── Main Component ──────────────────────────────────────────────────────────

export default function AccessPointsPage() {
  const { t } = useTranslation('accessPoints');
  const formatValue = useConfigValueFormatter();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  // The server's own rules (access_points.py): firmware has a permission of its own.
  const mayWrite = useMayWrite('network:write');
  const mayUpgrade = useMayWrite('firmware:upgrade');
  // A row goes by its own site; forgetting one removes a record, which takes an "admin" level there.
  const mayWriteAt = useMayWriteAt();
  const { deviceId: deviceIdFromUrl, tab: tabFromUrl } = useParams<{ deviceId?: string; tab?: string }>();
  const navigate = useNavigate();
  const [openedAP, setSelectedAP] = useState<AccessPointSummary | null>(null);
  const [activeTab, setActiveTab] = useState(tabFromUrl || 'overview');
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useRememberedState<string>('statusFilter', 'all');
  const [siteFilter, setSiteFilter] = useRememberedState<string>('siteFilter', 'all');

  const selectAP = useCallback((ap: AccessPointSummary | null) => {
    setSelectedAP(ap);
    if (ap) {
      navigate(`/access-points/${ap.id}/${activeTab}`, { replace: true });
    } else {
      navigate('/access-points', { replace: true });
      setActiveTab('overview');
    }
  }, [navigate, activeTab]);

  const switchTab = useCallback((tab: string) => {
    setActiveTab(tab);
    if (openedAP) {
      navigate(`/access-points/${openedAP.id}/${tab}`, { replace: true });
    }
  }, [openedAP, navigate]);

  // Dialogs
  const [renameDialogOpen, setRenameDialogOpen] = useState(false);
  const [renameName, setRenameName] = useState('');
  const [radioDialogOpen, setRadioDialogOpen] = useState(false);
  const [editingRadio, setEditingRadio] = useState<APRadio | null>(null);
  // The radio as it was when its dialog opened: only what differs is sent.
  const [radioWas, setRadioWas] = useState<APRadio | null>(null);
  const [confirmDialogOpen, setConfirmDialogOpen] = useState(false);
  const [confirmAction, setConfirmAction] = useState<{ action: string; apId: string; apName: string } | null>(null);
  // The detail Refresh only invalidated its queries: nothing on screen moved
  // while they refetched, so it read as a dead button. Track the refetch.
  const [detailRefreshing, setDetailRefreshing] = useState(false);
  const mounted = useMounted();

  // Site context
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // ── Data Fetching ────────────────────────────────────────────────────────

  const {
    data: accessPoints,
    isLoading: apLoading,
    error: apError,
    refetch: refetchAPs,
  } = useQuery({
    queryKey: ['access-points', { siteId: selectedSiteId }],
    queryFn: () => readAllPages(200, (page) =>
      accessPointsApi.listAccessPoints({ ...(selectedSiteId ? { site_id: selectedSiteId } : {}), page, per_page: 200 })),
    staleTime: 30000,
  });

  // The opened access point as the list has it now, so a rename or a status change shows here too.
  const selectedAP = (openedAP && accessPoints?.find((ap) => ap.id === openedAP.id)) || openedAP;
  usePageSite(selectedAP?.site_id);

  // Resolve /:deviceId from URL once AP list loads
  useEffect(() => {
    if (!accessPoints || !deviceIdFromUrl) return;
    if (selectedAP?.id === deviceIdFromUrl) return;
    const match = accessPoints.find((ap) => ap.id === deviceIdFromUrl);
    if (match) {
      setSelectedAP(match);
    }
  }, [accessPoints, deviceIdFromUrl, selectedAP?.id]);

  // Sync active tab from URL
  useEffect(() => {
    if (tabFromUrl && tabFromUrl !== activeTab) {
      setActiveTab(tabFromUrl);
    }
  }, [tabFromUrl, activeTab]);

  const {
    data: apDetail,
    isLoading: detailLoading,
    error: detailError,
    refetch: refetchDetail,
  } = useQuery({
    queryKey: ['access-point-detail', selectedAP?.id],
    queryFn: async () => {
      if (!selectedAP) return null;
      const response = await accessPointsApi.getAccessPoint(selectedAP.id);
      return response.data;
    },
    enabled: !!selectedAP,
    staleTime: 15000,
  });

  const {
    data: apClients,
    isLoading: clientsLoading,
    error: clientsError,
    refetch: refetchClients,
  } = useQuery({
    queryKey: ['access-point-clients', selectedAP?.id],
    queryFn: async () => {
      if (!selectedAP) return [];
      const response = await accessPointsApi.getClients(selectedAP.id);
      return response.data;
    },
    enabled: !!selectedAP && activeTab === 'clients',
    staleTime: 15000,
  });

  // The controller of this access point only: another one's readings would pass for its own.
  const controllerId = selectedAP?.controller_id || null;

  const {
    data: channelUtilization,
    isLoading: channelUtilLoading,
    error: channelUtilError,
    refetch: refetchChannelUtil,
  } = useQuery({
    queryKey: ['wifi-channel-util', controllerId],
    queryFn: async () => {
      if (!controllerId) return [];
      const response = await controllersApi.getChannelUtilization(controllerId);
      return response.data;
    },
    enabled: !!controllerId && activeTab === 'rf-health',
    staleTime: 15000,
  });

  const {
    data: rogueAps,
    isLoading: rogueLoading,
    error: rogueError,
    refetch: refetchRogueAps,
  } = useQuery({
    queryKey: ['wifi-rogue-aps', controllerId],
    queryFn: async () => {
      if (!controllerId) return [];
      const response = await controllersApi.getRogueAps(controllerId);
      return response.data;
    },
    enabled: !!controllerId && activeTab === 'rogue-aps',
    staleTime: 30000,
  });

  const {
    data: radioRead,
    isLoading: radioSettingsLoading,
    error: radioSettingsError,
    refetch: refetchRadioSettings,
  } = useQuery({
    queryKey: ['wifi-radio-settings', controllerId],
    queryFn: async () => {
      if (!controllerId) return null;
      const response = await controllersApi.getRadioSettings(controllerId);
      return { settings: response.data, siteId: response.headers?.['x-controller-site'] as string | undefined };
    },
    enabled: !!controllerId && activeTab === 'radio-settings',
    staleTime: 30000,
  });
  const radioSettings = radioRead?.settings;
  // {} is what the server sends for none: the tab was blank.
  const hasRadioSettings = !!radioSettings && typeof radioSettings === 'object' && Object.keys(radioSettings).length > 0;

  // The settings are those of one of the controller's own sites. Say which where it has several.
  const { data: controllerSites } = useQuery({
    queryKey: ['controller-remote-sites', controllerId],
    queryFn: async () => (await controllersApi.getRemoteSites(controllerId!)).data,
    enabled: !!controllerId && activeTab === 'radio-settings' && !!radioRead?.siteId,
    staleTime: 300000,
  });
  const radioSite = controllerSites && controllerSites.remote_sites.length > 1
    ? controllerSites.remote_sites.find((site) => site.id === radioRead?.siteId)
    : undefined;

  // ── Mutations ────────────────────────────────────────────────────────────

  const mutationErrorHandler = (err: any) => {
    toast({ title: t('AccessPointsPage.toast.errorTitle'), description: getApiErrorMessage(err, t('AccessPointsPage.toast.operationFailed')), variant: "destructive" });
  };

  const toastDone = (key: string, apId: string) =>
    toast({ title: t(`AccessPointsPage.toast.${key}`, { name: accessPoints?.find((ap) => ap.id === apId)?.name ?? openedAP?.name ?? '' }) });

  const rebootMutation = useMutation({
    mutationFn: (apId: string) => accessPointsApi.reboot(apId),
    onSuccess: (_res, apId) => {
      toastDone('rebootSent', apId);
      queryClient.invalidateQueries({ queryKey: ['access-points'] });
      queryClient.invalidateQueries({ queryKey: ['access-point-detail'] });
    },
    onError: mutationErrorHandler,
  });

  const locateMutation = useMutation({
    mutationFn: (apId: string) => accessPointsApi.locate(apId),
    onSuccess: (_res, apId) => toastDone('locateSent', apId),
    onError: mutationErrorHandler,
  });

  const ledMutation = useMutation({
    mutationFn: ({ apId, enabled }: { apId: string; enabled: boolean }) =>
      accessPointsApi.setLed(apId, enabled),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['access-point-detail'] });
    },
    onError: mutationErrorHandler,
  });

  const meshMutation = useMutation({
    mutationFn: ({ apId, enabled }: { apId: string; enabled: boolean }) =>
      accessPointsApi.setMesh(apId, enabled),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['access-point-detail'] });
    },
    onError: mutationErrorHandler,
  });

  const renameMutation = useMutation({
    mutationFn: ({ apId, name }: { apId: string; name: string }) =>
      accessPointsApi.rename(apId, name),
    onSuccess: (res, { name }) => {
      // FreeSDN keeps the new name even when the controller did not take it, and says so in the answer.
      const warning = readControllerWrite(res);
      toast(warning === null
        ? { title: t('AccessPointsPage.toast.renamed', { name }) }
        : {
            title: t('AccessPointsPage.toast.renamedLocalTitle'),
            description: t('AccessPointsPage.toast.renamedLocal', { warning: warning || t('AccessPointsPage.common.unknownLower') }),
            variant: 'destructive',
          });
      queryClient.invalidateQueries({ queryKey: ['access-points'] });
      queryClient.invalidateQueries({ queryKey: ['access-point-detail'] });
      setRenameDialogOpen(false);
    },
    onError: mutationErrorHandler,
  });

  const upgradeMutation = useMutation({
    mutationFn: (apId: string) => accessPointsApi.upgrade(apId),
    onSuccess: (_res, apId) => {
      toastDone('upgradeSent', apId);
      queryClient.invalidateQueries({ queryKey: ['access-points'] });
    },
    onError: mutationErrorHandler,
  });

  const adoptMutation = useMutation({
    mutationFn: (apId: string) => accessPointsApi.adopt(apId),
    onSuccess: (_res, apId) => {
      toastDone('adoptSent', apId);
    },
    onError: mutationErrorHandler,
    // Also after a refusal: somebody else may have had it adopted meanwhile.
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ['access-points'] });
      queryClient.invalidateQueries({ queryKey: ['access-point-detail'] });
    },
  });

  const forgetMutation = useMutation({
    mutationFn: (apId: string) => accessPointsApi.forget(apId),
    onSuccess: (_res, apId) => {
      toastDone('forgotten', apId);
      forgetDeviceLists(queryClient);
      selectAP(null);
    },
    onError: mutationErrorHandler,
  });

  const updateRadioMutation = useMutation({
    mutationFn: ({ apId, band, data }: { apId: string; band: string; data: Partial<APRadio> }) =>
      accessPointsApi.updateRadio(apId, band, data),
    onSuccess: (_res, { apId }) => {
      toastDone('radioSent', apId);
      queryClient.invalidateQueries({ queryKey: ['access-point-detail'] });
      setRadioDialogOpen(false);
    },
    onError: mutationErrorHandler,
  });


  // ── Filters ──────────────────────────────────────────────────────────────

  // Unique sites for filter dropdown
  const uniqueSites = useMemo(() => {
    if (!accessPoints) return [];
    const sites = new Map<string, string>();
    accessPoints.forEach((ap) => {
      if (ap.site_id && ap.site_name) sites.set(ap.site_id, ap.site_name);
    });
    return Array.from(sites.entries()).map(([id, name]) => ({ id, name })).sort((a, b) => a.name.localeCompare(b.name));
  }, [accessPoints]);

  const filteredAPs = useMemo(() => {
    if (!accessPoints) return [];
    return accessPoints.filter((ap) => {
      if (searchQuery) {
        const q = searchQuery.toLowerCase();
        if (
          !(ap.name ?? '').toLowerCase().includes(q) &&
          !(ap.model ?? '').toLowerCase().includes(q) &&
          !(ap.mac_address ?? '').toLowerCase().includes(q) &&
          !(ap.ip_address ?? '').toLowerCase().includes(q) &&
          !(ap.site_name || '').toLowerCase().includes(q)
        ) return false;
      }
      if (statusFilter !== 'all' && ap.status !== statusFilter) return false;
      if (siteFilter !== 'all' && ap.site_id !== siteFilter) return false;
      return true;
    });
  }, [accessPoints, searchQuery, statusFilter, siteFilter]);

  // ── Summary Stats ────────────────────────────────────────────────────────

  const stats = useMemo(() => {
    if (!accessPoints) return { total: 0, online: 0, offline: 0, clients: 0 };
    // null: the controller did not report it. Known for none of them, the total is not known either.
    const reported = accessPoints.filter((a) => a.clients != null);
    return {
      total: accessPoints.length,
      online: accessPoints.filter(a => a.status === 'online').length,
      offline: accessPoints.filter(a => a.status === 'offline').length,
      clients: accessPoints.length > 0 && reported.length === 0 ? '-' : reported.reduce((sum, a) => sum + (a.clients ?? 0), 0),
    };
  }, [accessPoints]);

  // ── CSV Export ───────────────────────────────────────────────────────────

  const handleExport = useCallback(() => {
    if (filteredAPs.length === 0) {
      toast({ title: t('AccessPointsPage.toast.errorTitle'), description: t('AccessPointsPage.list.emptyTitle'), variant: "destructive" });
      return;
    }
    const headers = ['Name', 'Model', 'Vendor', 'MAC address', 'IP address', 'Site', 'Status', 'Firmware', 'Clients', 'Uptime (s)', 'CPU %', 'Memory %'];
    // Route through the shared guarded escaper: it adds the spreadsheet
    // formula-injection neutralisation this local copy
    // lacked, and also quotes on a bare CR.
    const escape = (val: unknown) => escapeCell(val);
    const rows = filteredAPs.map((ap) => [
      ap.name, ap.model, ap.vendor, ap.mac_address, ap.ip_address, ap.site_name,
      ap.status, ap.firmware_version, ap.clients, ap.uptime, ap.cpu_usage, ap.memory_usage,
    ].map(escape).join(','));
    const csv = [headers.join(','), ...rows].join('\n');
    downloadCsv(`access-points-${localDate()}.csv`, csv);
  }, [filteredAPs, toast, t]);

  // ── Confirm Action Handler ───────────────────────────────────────────────

  const handleConfirmAction = () => {
    if (!confirmAction) return;
    switch (confirmAction.action) {
      case 'reboot':
        rebootMutation.mutate(confirmAction.apId);
        break;
      case 'upgrade':
        upgradeMutation.mutate(confirmAction.apId);
        break;
      case 'forget':
        forgetMutation.mutate(confirmAction.apId);
        break;
    }
    setConfirmDialogOpen(false);
    setConfirmAction(null);
  };

  const openConfirmDialog = (action: string, apId: string, apName: string) => {
    setConfirmAction({ action, apId, apName });
    setConfirmDialogOpen(true);
  };

  // ════════════════════════════════════════════════════════════════════════════
  // AP Detail View
  // ════════════════════════════════════════════════════════════════════════════

  if (selectedAP) {
    const detail = apDetail as AccessPointDetail | null;
    const radios = (detail?.radios?.length ? detail.radios : selectedAP.radios) ?? [];
    // Values only the detail read has: a placeholder while it runs, "-" after it failed, never 0 or "Disabled".
    const live = (value: React.ReactNode) => (detail ? value : detailLoading ? <Skeleton className="h-4 w-12" /> : '-');
    const channelText = (channel: number | null) => (channel === 0 ? t('AccessPointsPage.common.auto') : channel ?? '-');
    const txPowerText = (dbm: number | null) => (dbm == null ? '-' : `${dbm} dBm`);
    const ssids = detail?.ssid_overrides || [];
    const clients = Array.isArray(apClients) ? apClients : [];
    const radioChanges: Partial<APRadio> = {};
    if (editingRadio && radioWas) {
      if (editingRadio.channel !== radioWas.channel) radioChanges.channel = editingRadio.channel;
      if (editingRadio.tx_power !== radioWas.tx_power) radioChanges.tx_power = editingRadio.tx_power;
    }
    // The channel in use can be one the list lacks (channel 3 on 2.4 GHz): without it the field was blank.
    const listedChannels = RADIO_CHANNELS[getCanonicalBand(editingRadio?.band ?? '')] ?? [];
    const radioChannels = radioWas?.channel && !listedChannels.includes(radioWas.channel)
      ? [...listedChannels, radioWas.channel].sort((a, b) => a - b)
      : listedChannels;

    return (
      <div className="space-y-6">
        {/* Header */}
        <PageHeader
          icon={Wifi}
          title={selectedAP.name}
          description={[
            [vendorLabel(selectedAP.vendor), selectedAP.model].filter(Boolean).join(' '),
            selectedAP.mac_address,
            selectedAP.ip_address,
          ].filter(Boolean).join(' • ')}
          breadcrumbs={
            <button
              type="button"
              onClick={() => selectAP(null)}
              className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              {t('AccessPointsPage.detail.back')}
            </button>
          }
          actions={
            <>
              <Badge variant={statusTone(selectedAP.status)}>
                {statusText(t, selectedAP.status)}
              </Badge>
              <Button
                variant="outline"
                size="sm"
                busy={detailRefreshing}
                onClick={() => {
                  setDetailRefreshing(true);
                  Promise.allSettled([
                    queryClient.invalidateQueries({ queryKey: ['access-point-detail', selectedAP.id] }),
                    queryClient.invalidateQueries({ queryKey: ['access-point-clients', selectedAP.id] }),
                    new Promise((resolve) => setTimeout(resolve, 400)),
                  ]).then(() => { if (mounted.current) setDetailRefreshing(false); });
                }}
              >
                <RefreshCw className={cn('mr-2 h-4 w-4', detailRefreshing && 'animate-spin')} />
                {t('AccessPointsPage.detail.refresh')}
              </Button>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button aria-label={t('common:moreActions')} variant="outline" size="sm">
                    <MoreVertical className="h-4 w-4" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuItem disabled={!mayWrite} onClick={() => {
                    setRenameName(selectedAP.name);
                    setRenameDialogOpen(true);
                  }}>
                    <Edit className="mr-2 h-4 w-4" />
                    {t('AccessPointsPage.actions.rename')}
                  </DropdownMenuItem>
                  <DropdownMenuItem disabled={!mayWrite || locateMutation.isPending} onClick={() => locateMutation.mutate(selectedAP.id)}>
                    <Locate className="mr-2 h-4 w-4" />
                    {t('AccessPointsPage.actions.locateFlashLed')}
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem disabled={!mayWrite} onClick={() => openConfirmDialog('reboot', selectedAP.id, selectedAP.name)}>
                    <RotateCw className="mr-2 h-4 w-4" />
                    {t('AccessPointsPage.actions.reboot')}
                  </DropdownMenuItem>
                  <DropdownMenuItem disabled={!mayUpgrade} onClick={() => openConfirmDialog('upgrade', selectedAP.id, selectedAP.name)}>
                    <ArrowUpCircle className="mr-2 h-4 w-4" />
                    {t('AccessPointsPage.actions.upgradeFirmware')}
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    className="text-destructive"
                    disabled={!mayWriteAt('network:write', selectedAP.site_id, 'admin')}
                    onClick={() => openConfirmDialog('forget', selectedAP.id, selectedAP.name)}
                  >
                    <Trash2 className="mr-2 h-4 w-4" />
                    {t('AccessPointsPage.actions.forgetDevice')}
                  </DropdownMenuItem>
                  <RightsNote
                    inMenu
                    show={(mayWrite || mayUpgrade) && !(mayWrite && mayUpgrade && mayWriteAt('network:write', selectedAP.site_id, 'admin'))}
                  />
                </DropdownMenuContent>
              </DropdownMenu>
            </>
          }
        />

        <ViewOnlyNote show={!mayWrite && !mayUpgrade} />

        {detailError && (
          <InlineErrorBanner onRetry={() => void refetchDetail()}>
            {t('AccessPointsPage.detail.readFailed', { reason: getApiErrorMessage(detailError) })}
          </InlineErrorBanner>
        )}

        {detail?.is_live === false && (
          <p className="text-sm text-muted-foreground">{t('AccessPointsPage.detail.onRecord')}</p>
        )}

        {/* Summary Cards */}
        <div className="grid grid-cols-2 gap-4 md:grid-cols-5 max-md:[&>*:last-child:nth-child(odd)]:col-span-2">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">{t('AccessPointsPage.summary.clients')}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex items-center gap-2">
                <Users className="h-5 w-5 text-info" />
                <span className="text-2xl font-bold">{detail?.clients ?? selectedAP.clients ?? '-'}</span>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">{t('AccessPointsPage.summary.cpuMemory')}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-1">
                <div className="flex items-center justify-between text-sm">
                  <span>{t('AccessPointsPage.summary.cpu')}</span>
                  <span className="font-medium">{live(formatPercent(detail?.cpu_usage))}</span>
                </div>
                <Progress value={detail?.cpu_usage ?? 0} className="h-1.5" />
                <div className="flex items-center justify-between text-sm">
                  <span>{t('AccessPointsPage.summary.mem')}</span>
                  <span className="font-medium">{live(formatPercent(detail?.memory_usage))}</span>
                </div>
                <Progress value={detail?.memory_usage ?? 0} className="h-1.5" />
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">{t('AccessPointsPage.summary.uptime')}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex items-center gap-2">
                <Clock className="h-5 w-5 text-muted-foreground" />
                <span className="text-xl font-bold">{live(formatUptime(detail?.uptime ?? 0))}</span>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">{t('AccessPointsPage.summary.radios')}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap gap-1.5">
                {radios.map((r) => (
                  <Badge key={r.band} variant="outline" className="whitespace-nowrap text-xs">
                    <BandIcon band={r.band} />{getBandLabel(r.band)}
                  </Badge>
                ))}
                {radios.length === 0 && <span className="text-sm text-muted-foreground">{t('AccessPointsPage.summary.noRadios')}</span>}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">{t('AccessPointsPage.summary.controls')}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex flex-col gap-2">
                <div className="flex items-center justify-between">
                  <span className="text-sm">
                    {t('AccessPointsPage.summary.led')}
                    {detail && detail.led_enabled == null && (
                      <span className="ml-1 text-xs text-muted-foreground">({t('AccessPointsPage.common.unknownLower')})</span>
                    )}
                  </span>
                  <Switch aria-label={t('AccessPointsPage.summary.led')}
                    checked={detail?.led_enabled ?? false}
                    onCheckedChange={(checked) => ledMutation.mutate({ apId: selectedAP.id, enabled: checked })}
                    disabled={!mayWrite || !detail || ledMutation.isPending}
                  />
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-sm">{t('AccessPointsPage.summary.mesh')}</span>
                  <Switch aria-label={t('AccessPointsPage.summary.mesh')}
                    checked={detail?.mesh_enabled ?? false}
                    onCheckedChange={(checked) => meshMutation.mutate({ apId: selectedAP.id, enabled: checked })}
                    disabled={!mayWrite || !detail || meshMutation.isPending}
                  />
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Tabs */}
        <Tabs value={activeTab} onValueChange={switchTab}>
          <TabsList>
            <TabsTrigger value="overview">{t('AccessPointsPage.tabs.overview')}</TabsTrigger>
            <TabsTrigger value="radios">{t('AccessPointsPage.tabs.radios')}</TabsTrigger>
            <TabsTrigger value="ssids">{t('AccessPointsPage.tabs.ssids')}</TabsTrigger>
            <TabsTrigger value="clients">{t('AccessPointsPage.tabs.clients')}</TabsTrigger>
            <TabsTrigger value="config">{t('AccessPointsPage.tabs.configuration')}</TabsTrigger>
            <TabsTrigger value="rf-health">{t('AccessPointsPage.tabs.rfHealth')}</TabsTrigger>
            <TabsTrigger value="rogue-aps">{t('AccessPointsPage.tabs.rogueAps')}</TabsTrigger>
            <TabsTrigger value="radio-settings">{t('AccessPointsPage.tabs.radioSettings')}</TabsTrigger>
          </TabsList>

          {/* ── Overview Tab ─────────────────────────────────────────────── */}
          <TabsContent value="overview" className="space-y-4">
            <div className="grid gap-4 md:grid-cols-2">
              {/* Device Info */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">{t('AccessPointsPage.overview.deviceInformation')}</CardTitle>
                </CardHeader>
                <CardContent>
                  <dl className="grid grid-cols-2 gap-y-3 text-sm">
                    <dt className="text-muted-foreground">{t('AccessPointsPage.overview.model')}</dt>
                    <dd className="font-medium">{selectedAP.model || '-'}</dd>
                    <dt className="text-muted-foreground">{t('AccessPointsPage.overview.vendor')}</dt>
                    <dd className="font-medium">{vendorLabel(selectedAP.vendor) || '-'}</dd>
                    <dt className="text-muted-foreground">{t('AccessPointsPage.overview.macAddress')}</dt>
                    <dd className="font-mono text-xs">{selectedAP.mac_address}</dd>
                    <dt className="text-muted-foreground">{t('AccessPointsPage.overview.ipAddress')}</dt>
                    <dd className="font-mono text-xs">{selectedAP.ip_address || '-'}</dd>
                    <dt className="text-muted-foreground">{t('AccessPointsPage.overview.serialNumber')}</dt>
                    <dd className="font-mono text-xs">{(detail as AccessPointDetail)?.serial_number || '-'}</dd>
                    <dt className="text-muted-foreground">{t('AccessPointsPage.overview.firmware')}</dt>
                    <dd className="font-medium text-xs">{selectedAP.firmware_version || '-'}</dd>
                    <dt className="text-muted-foreground">{t('AccessPointsPage.overview.site')}</dt>
                    <dd className="font-medium">{selectedAP.site_name || '-'}</dd>
                    <dt className="text-muted-foreground">{t('AccessPointsPage.overview.mesh')}</dt>
                    <dd>{live(detail?.mesh_enabled ? <Badge variant="default">{t('AccessPointsPage.common.enabled')}</Badge> : <Badge variant="outline">{t('AccessPointsPage.common.disabled')}</Badge>)}</dd>
                  </dl>
                </CardContent>
              </Card>

              {/* Radio Summary */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">{t('AccessPointsPage.overview.radioSummary')}</CardTitle>
                </CardHeader>
                <CardContent>
                  {radios.length === 0 ? (
                    <p className="text-muted-foreground text-sm">{t('AccessPointsPage.overview.noRadioData')}</p>
                  ) : (
                    <div className="space-y-4">
                      {radios.map((radio) => (
                        <div key={radio.band} className="rounded-lg border p-3 space-y-2">
                          <div className="flex items-center justify-between">
                            <div className="flex items-center gap-2">
                              <Radio className="h-4 w-4 text-info" />
                              <span className="font-semibold">{getBandLabel(radio.band)}</span>
                            </div>
                            <Badge variant="outline" className="text-xs">
                              {t('AccessPointsPage.common.ch')} {channelText(radio.channel)}
                            </Badge>
                          </div>
                          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-2 text-sm">
                            <div>
                              <span className="text-muted-foreground">{t('AccessPointsPage.radio.width')}</span>
                              <p className="font-medium">{getChannelWidthLabel(radio.channel_width)}</p>
                            </div>
                            <div>
                              <span className="text-muted-foreground">{t('AccessPointsPage.radio.txPower')}</span>
                              <p className="font-medium">{txPowerText(radio.tx_power)}</p>
                            </div>
                            <div>
                              <span className="text-muted-foreground">{t('AccessPointsPage.radio.clients')}</span>
                              <p className="font-medium">{radio.clients ?? '-'}</p>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* SSID Overview */}
            <Card>
              <CardHeader>
                <CardTitle className="text-base">{t('AccessPointsPage.ssids.overridesTitle')}</CardTitle>
                <CardDescription>{t('AccessPointsPage.ssids.overridesCardDescription')}</CardDescription>
              </CardHeader>
              <CardContent>
                {!detail ? (
                  <div className="text-muted-foreground text-sm">{live(null)}</div>
                ) : detail.ssid_overrides === null ? (
                  <p className="text-muted-foreground text-sm">{t('AccessPointsPage.ssids.notRead')}</p>
                ) : ssids.length === 0 ? (
                  <p className="text-muted-foreground text-sm">{t('AccessPointsPage.ssids.noneConfigured')}</p>
                ) : (
                  <div className="grid gap-3 md:grid-cols-3">
                    {ssids.map((ssid) => (
                      <div key={ssid.index} className="rounded-lg border p-3 space-y-2">
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-2">
                            <Wifi className="h-4 w-4" />
                            <span className="font-semibold text-sm">{ssid.ssid}</span>
                          </div>
                          <Badge variant={ssid.ssidEnable ? 'default' : 'secondary'} className="text-xs">
                            {ssid.ssidEnable ? t('AccessPointsPage.common.active') : t('AccessPointsPage.common.disabled')}
                          </Badge>
                        </div>
                        <div className="flex items-center gap-3 text-xs text-muted-foreground">
                          <span><Shield className="inline h-3 w-3 mr-1" />{getSecurityLabel(ssid.security, t)}</span>
                          <span>VLAN {ssid.vlanId}</span>
                          {(ssid.supportBands ?? []).includes(0) && <Badge variant="outline" className="text-[10px] px-1">2.4G</Badge>}
                          {(ssid.supportBands ?? []).includes(1) && <Badge variant="outline" className="text-[10px] px-1">5G</Badge>}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          {/* ── Radios Tab ───────────────────────────────────────────────── */}
          <TabsContent value="radios" className="space-y-4">
            {radios.length === 0 ? (
              <Card>
                <CardContent noOffset className="py-8 text-center text-muted-foreground">
                  <WifiOff className="mx-auto h-12 w-12 mb-4 opacity-30" />
                  <p>{t('AccessPointsPage.radio.noDataForAp')}</p>
                </CardContent>
              </Card>
            ) : (
              radios.map((radio) => (
                <Card key={radio.band}>
                  <CardHeader className="flex flex-row items-center justify-between">
                    <div className="flex items-center gap-3">
                      <div className="rounded-lg bg-info/10 p-2">
                        <Radio className="h-5 w-5 text-info" />
                      </div>
                      <div>
                        <CardTitle className="text-lg">{t('AccessPointsPage.radio.bandRadio', { band: getBandLabel(radio.band) })}</CardTitle>
                        <CardDescription>
                          {t('AccessPointsPage.radio.channel')} {channelText(radio.channel)} • {getChannelWidthLabel(radio.channel_width)} • {txPowerText(radio.tx_power)}
                        </CardDescription>
                      </div>
                    </div>
                    <Button
                      variant="outline"
                      size="sm"
                      aria-label={t('AccessPointsPage.radioDialog.title', { band: getBandLabel(radio.band) })}
                      disabled={!mayWrite}
                      onClick={() => {
                        setEditingRadio(radio);
                        setRadioWas(radio);
                        setRadioDialogOpen(true);
                      }}
                    >
                      <Settings className="mr-2 h-4 w-4" />
                      {t('AccessPointsPage.radio.configure')}
                    </Button>
                  </CardHeader>
                  <CardContent>
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                      <div className="rounded-lg border p-3 text-center">
                        <p className="text-sm text-muted-foreground">{t('AccessPointsPage.radio.channel')}</p>
                        <p className="text-2xl font-bold">{channelText(radio.channel)}</p>
                      </div>
                      <div className="rounded-lg border p-3 text-center">
                        <p className="text-sm text-muted-foreground">{t('AccessPointsPage.radio.width')}</p>
                        <p className="text-lg font-bold">{getChannelWidthLabel(radio.channel_width)}</p>
                      </div>
                      <div className="rounded-lg border p-3 text-center">
                        <p className="text-sm text-muted-foreground">{t('AccessPointsPage.radio.txPower')}</p>
                        <p className="text-2xl font-bold">{radio.tx_power ?? '-'}{radio.tx_power != null && <span className="text-sm text-muted-foreground ml-1">dBm</span>}</p>
                      </div>
                      <div className="rounded-lg border p-3 text-center">
                        <p className="text-sm text-muted-foreground">{t('AccessPointsPage.radio.clients')}</p>
                        <p className="text-2xl font-bold">{radio.clients ?? '-'}</p>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))
            )}
          </TabsContent>

          {/* ── SSIDs Tab ────────────────────────────────────────────────── */}
          <TabsContent value="ssids" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle>{t('AccessPointsPage.ssids.overridesTitle')}</CardTitle>
                <CardDescription>
                  {t('AccessPointsPage.ssids.overridesTabDescription')}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {!detail ? (
                  <div className="flex justify-center py-8 text-muted-foreground">{live(null)}</div>
                ) : detail.ssid_overrides === null ? (
                  <p className="py-8 text-center text-muted-foreground">{t('AccessPointsPage.ssids.notRead')}</p>
                ) : ssids.length === 0 ? (
                  <div className="py-8 text-center text-muted-foreground">
                    <Wifi className="mx-auto h-12 w-12 mb-4 opacity-30" />
                    <p>{t('AccessPointsPage.ssids.noneForAp')}</p>
                  </div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('AccessPointsPage.ssids.colSsid')}</TableHead>
                        <TableHead>{t('AccessPointsPage.ssids.colGlobalName')}</TableHead>
                        <TableHead>{t('AccessPointsPage.ssids.colSecurity')}</TableHead>
                        <TableHead>{t('AccessPointsPage.ssids.colBands')}</TableHead>
                        <TableHead>{t('AccessPointsPage.ssids.colVlan')}</TableHead>
                        <TableHead>{t('AccessPointsPage.ssids.colStatus')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {ssids.map((ssid) => (
                        <TableRow key={ssid.index}>
                          <TableCell>
                            <div className="flex items-center gap-2">
                              <Wifi className="h-4 w-4 text-info" />
                              <span className="font-medium">{ssid.ssid}</span>
                            </div>
                          </TableCell>
                          <TableCell className="text-muted-foreground">{ssid.globalSsid}</TableCell>
                          <TableCell>
                            <Badge variant="outline" className="text-xs">
                              <Shield className="mr-1 h-3 w-3" />
                              {getSecurityLabel(ssid.security, t)}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <div className="flex gap-1">
                              {(ssid.supportBands ?? []).includes(0) && <Badge variant="outline" className="text-xs">2.4G</Badge>}
                              {(ssid.supportBands ?? []).includes(1) && <Badge variant="outline" className="text-xs">5G</Badge>}
                            </div>
                          </TableCell>
                          <TableCell>
                            {ssid.vlanEnable ? (
                              <Badge variant="outline">{ssid.vlanId}</Badge>
                            ) : (
                              <span className="text-muted-foreground text-xs">{t('AccessPointsPage.common.default')}</span>
                            )}
                          </TableCell>
                          <TableCell>
                            <Badge variant={ssid.ssidEnable ? 'default' : 'secondary'}>
                              {ssid.ssidEnable ? t('AccessPointsPage.common.active') : t('AccessPointsPage.common.disabled')}
                            </Badge>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          {/* ── Clients Tab ──────────────────────────────────────────────── */}
          <TabsContent value="clients" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle>{t('AccessPointsPage.clients.title')}</CardTitle>
                <CardDescription>
                  {t('AccessPointsPage.clients.description')}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {clientsLoading ? (
                  <div className="py-8 text-center text-muted-foreground">{t('AccessPointsPage.clients.loading')}</div>
                ) : clientsError && parseApiError(clientsError).status === 501 ? (
                  <p className="py-8 text-center text-muted-foreground">{t('AccessPointsPage.common.notServed')}</p>
                ) : clientsError ? (
                  <ErrorState error={clientsError} onRetry={() => void refetchClients()} variant="compact" />
                ) : clients.length === 0 ? (
                  <EmptyState
                    icon={Users}
                    title={t('AccessPointsPage.clients.emptyTitle')}
                    description={t('AccessPointsPage.clients.emptyDescription')}
                    variant="compact"
                  />
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('AccessPointsPage.clients.colName')}</TableHead>
                        <TableHead>{t('AccessPointsPage.clients.colMac')}</TableHead>
                        <TableHead>{t('AccessPointsPage.clients.colIp')}</TableHead>
                        <TableHead>{t('AccessPointsPage.clients.colSsid')}</TableHead>
                        <TableHead>{t('AccessPointsPage.clients.colBand')}</TableHead>
                        <TableHead>{t('AccessPointsPage.clients.colSignal')}</TableHead>
                        <TableHead>{t('AccessPointsPage.clients.colRate')}</TableHead>
                        <TableHead>{t('AccessPointsPage.clients.colUptime')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {clients.map((client: APClient) => (
                        <TableRow key={client.mac_address}>
                          <TableCell>
                            <div className="flex items-center gap-2">
                              <Smartphone className="h-4 w-4 text-muted-foreground" />
                              <span className="font-medium">{client.name || t('AccessPointsPage.common.unknown')}</span>
                            </div>
                          </TableCell>
                          <TableCell className="font-mono text-xs">{client.mac_address}</TableCell>
                          <TableCell className="font-mono text-xs">{client.ip_address || '-'}</TableCell>
                          <TableCell>{client.ssid || '-'}</TableCell>
                          <TableCell className="whitespace-nowrap">
                            {client.band ? <Badge variant="outline" className="text-xs">{getBandLabel(client.band)}</Badge> : '-'}
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            {client.signal == null ? '-' : <div className="flex items-center gap-1">
                              <Signal className="h-3 w-3" />
                              <span className={`text-sm ${
                                client.signal > -50 ? 'text-success' :
                                client.signal > -70 ? 'text-warning' : 'text-destructive'
                              }`}>
                                {client.signal} dBm
                              </span>
                            </div>}
                          </TableCell>
                          <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                            <div>↓ {formatLinkRate(client.rx_rate)}</div>
                            <div>↑ {formatLinkRate(client.tx_rate)}</div>
                          </TableCell>
                          <TableCell className="text-sm">{formatUptime(client.uptime)}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          {/* ── Configuration Tab ────────────────────────────────────────── */}
          <TabsContent value="config" className="space-y-4">
            <div className="grid gap-4 md:grid-cols-2">
              {/* LAN Port Config */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">{t('AccessPointsPage.config.lanPort')}</CardTitle>
                  <CardDescription>{t('AccessPointsPage.config.lanPortDescription')}</CardDescription>
                </CardHeader>
                <CardContent>
                  <dl className="grid grid-cols-2 gap-y-3 text-sm">
                    <dt className="text-muted-foreground">{t('AccessPointsPage.config.vlanEnabled')}</dt>
                    <dd>{live(detail?.lan_port_vlan_enabled ? <Badge variant="default">{t('AccessPointsPage.common.yes')}</Badge> : <Badge variant="outline">{t('AccessPointsPage.common.no')}</Badge>)}</dd>
                    <dt className="text-muted-foreground">{t('AccessPointsPage.config.vlanId')}</dt>
                    <dd className="font-medium">{detail?.lan_port_vlan_id ?? '-'}</dd>
                    <dt className="text-muted-foreground">{t('AccessPointsPage.config.poe')}</dt>
                    <dd>
                      {detail?.lan_port_poe_enabled == null ? '-' :
                        detail.lan_port_poe_enabled ? <Badge variant="default">{t('AccessPointsPage.config.powered')}</Badge> : <Badge variant="outline">{t('AccessPointsPage.common.no')}</Badge>
                      }
                    </dd>
                  </dl>
                </CardContent>
              </Card>

              {/* Location */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">{t('AccessPointsPage.config.location')}</CardTitle>
                  <CardDescription>{t('AccessPointsPage.config.locationDescription')}</CardDescription>
                </CardHeader>
                <CardContent>
                  {!detail ? (
                    <div className="flex justify-center py-4 text-sm text-muted-foreground">{live(null)}</div>
                  ) : detail.location?.latitude != null ? (
                    <dl className="grid grid-cols-2 gap-y-3 text-sm">
                      <dt className="text-muted-foreground">{t('AccessPointsPage.config.latitude')}</dt>
                      <dd className="font-mono">{detail.location.latitude}</dd>
                      <dt className="text-muted-foreground">{t('AccessPointsPage.config.longitude')}</dt>
                      <dd className="font-mono">{detail.location.longitude}</dd>
                    </dl>
                  ) : (
                    <div className="py-4 text-center text-muted-foreground text-sm">
                      <Globe className="mx-auto h-8 w-8 mb-2 opacity-30" />
                      <p>{t('AccessPointsPage.config.noLocationSet')}</p>
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Firmware */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">{t('AccessPointsPage.config.firmware')}</CardTitle>
                </CardHeader>
                <CardContent>
                  <dl className="grid grid-cols-2 gap-y-3 text-sm">
                    <dt className="text-muted-foreground">{t('AccessPointsPage.config.currentVersion')}</dt>
                    <dd className="font-medium text-xs">{selectedAP.firmware_version || '-'}</dd>
                    <dt className="text-muted-foreground">{t('AccessPointsPage.config.updateAvailableLabel')}</dt>
                    <dd>
                      {selectedAP.update_available ? (
                        <Badge variant="destructive" className="text-xs">
                          <ArrowUpCircle className="mr-1 h-3 w-3" />
                          {t('AccessPointsPage.config.updateAvailable')}
                        </Badge>
                      ) : (
                        // Not "up to date": the server also answers false when it never read an update state.
                        <span className="text-muted-foreground">
                          {selectedAP.update_available == null ? t('AccessPointsPage.common.unknown') : t('AccessPointsPage.config.noUpdateReported')}
                        </span>
                      )}
                    </dd>
                  </dl>
                  {selectedAP.update_available && (
                    <Button
                      variant="outline"
                      size="sm"
                      className="mt-3"
                      disabled={!mayUpgrade}
                      onClick={() => openConfirmDialog('upgrade', selectedAP.id, selectedAP.name)}
                    >
                      <ArrowUpCircle className="mr-2 h-4 w-4" />
                      {t('AccessPointsPage.actions.upgradeFirmware')}
                    </Button>
                  )}
                </CardContent>
              </Card>

              {/* Quick Actions */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">{t('AccessPointsPage.config.quickActions')}</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-2 gap-2">
                    <Button variant="outline" size="sm" onClick={() => locateMutation.mutate(selectedAP.id)} disabled={!mayWrite || locateMutation.isPending}>
                      <Locate className="mr-2 h-4 w-4" />
                      {t('AccessPointsPage.actions.locate')}
                    </Button>
                    <Button variant="outline" size="sm" disabled={!mayWrite} onClick={() => openConfirmDialog('reboot', selectedAP.id, selectedAP.name)}>
                      <RotateCw className="mr-2 h-4 w-4" />
                      {t('AccessPointsPage.actions.reboot')}
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => ledMutation.mutate({ apId: selectedAP.id, enabled: !(detail?.led_enabled ?? false) })}
                      disabled={!mayWrite || ledMutation.isPending}
                    >
                      {detail?.led_enabled ? <LightbulbOff className="mr-2 h-4 w-4" /> : <Lightbulb className="mr-2 h-4 w-4" />}
                      {detail?.led_enabled ? t('AccessPointsPage.actions.ledOff') : t('AccessPointsPage.actions.ledOn')}
                    </Button>
                    {/* Only where the server takes it: one in use is refused as "already adopted". */}
                    {detail?.can_be_adopted && (
                      <Button variant="outline" size="sm" onClick={() => adoptMutation.mutate(selectedAP.id)} disabled={!mayWrite || adoptMutation.isPending}>
                        <CheckCircle className="mr-2 h-4 w-4" />
                        {t('AccessPointsPage.actions.adopt')}
                      </Button>
                    )}
                  </div>
                </CardContent>
              </Card>
            </div>
          </TabsContent>

          {/* ── RF Health Tab ────────────────────────────────────────── */}
          <TabsContent value="rf-health" className="space-y-4">
            {!controllerId && (
              <Card>
                <CardContent noOffset className="py-8 text-center text-muted-foreground">
                  {t('AccessPointsPage.rfHealth.noController')}
                </CardContent>
              </Card>
            )}
            {controllerId && channelUtilLoading && (
              <div className="flex items-center justify-center py-8">
                <RefreshCw className="h-6 w-6 animate-spin text-muted-foreground" />
              </div>
            )}
            {controllerId && !channelUtilLoading && channelUtilError && (
              <ControllerReadError
                error={channelUtilError}
                message={t('AccessPointsPage.rfHealth.loadError')}
                onRetry={() => refetchChannelUtil()}
              />
            )}
            {controllerId && !channelUtilLoading && !channelUtilError && (!channelUtilization || channelUtilization.length === 0) && (
              <EmptyState
                icon={BarChart3}
                title={t('AccessPointsPage.rfHealth.noChannelDataTitle')}
                description={t('AccessPointsPage.rfHealth.noChannelDataDescription')}
              />
            )}
            {channelUtilization && channelUtilization.length > 0 && (
              <>
                {/* Per-band summary cards */}
                <div className="grid gap-4 md:grid-cols-3">
                  {['2g', '5g', '6g'].map(band => {
                    const bandData = channelUtilization.filter((d: any) => d.band === band);
                    if (bandData.length === 0) return null;
                    const avgUtil = reportedMean(bandData, 'utilization_percent');
                    const avgInterference = reportedMean(bandData, 'interference_percent');
                    const clients = reported(bandData, 'client_count');
                    return (
                      <Card key={band}>
                        <CardHeader className="pb-2">
                          <CardTitle className="text-sm font-medium flex items-center gap-2">
                            <BandIcon band={band} />{getBandLabel(band)}
                          </CardTitle>
                        </CardHeader>
                        <CardContent className="space-y-3">
                          <div>
                            <div className="flex justify-between text-sm mb-1">
                              <span className="text-muted-foreground">{t('AccessPointsPage.rfHealth.utilization')}</span>
                              <span className={cn('font-medium', loadTone(avgUtil, 40, 70, 'text-success'))}>{percentOrDash(avgUtil)}</span>
                            </div>
                            {avgUtil != null && <Progress value={avgUtil} className="h-2" />}
                          </div>
                          <div>
                            <div className="flex justify-between text-sm mb-1">
                              <span className="text-muted-foreground">{t('AccessPointsPage.rfHealth.interference')}</span>
                              <span className={cn('font-medium', loadTone(avgInterference, 15, 30, 'text-success'))}>{percentOrDash(avgInterference)}</span>
                            </div>
                            {avgInterference != null && <Progress value={avgInterference} className="h-2" />}
                          </div>
                          <div className="flex justify-between text-sm">
                            <span className="text-muted-foreground">{t('AccessPointsPage.rfHealth.aps')}</span>
                            <span className="font-medium">{bandData.length}</span>
                          </div>
                          <div className="flex justify-between text-sm">
                            <span className="text-muted-foreground">{t('AccessPointsPage.rfHealth.clients')}</span>
                            <span className="font-medium">{clients.length > 0 ? clients.reduce((sum, n) => sum + n, 0) : '-'}</span>
                          </div>
                        </CardContent>
                      </Card>
                    );
                  })}
                </div>

                {/* Channel Heatmap · visual grid of APs × Channels */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">{t('AccessPointsPage.rfHealth.channelHeatmap')}</CardTitle>
                    <CardDescription>{t('AccessPointsPage.rfHealth.channelHeatmapDescription')}</CardDescription>
                  </CardHeader>
                  <CardContent>
                    {(() => {
                      // Group by band, then build AP×Channel grid
                      const bands = ['2g', '5g', '6g'] as const;
                      return bands.map(band => {
                        const bandItems = channelUtilization.filter((d: any) => d.band === band);
                        if (bandItems.length === 0) return null;

                        // Collect unique channels and APs for this band
                        const channels = [...new Set<number>(bandItems.map((d: any) => d.channel as number))].sort((a: number, b: number) => a - b);
                        const aps: [string, string][] = [...new Map<string, string>(bandItems.map((d: any) => [d.ap_mac as string, (d.ap_name || d.ap_mac) as string])).entries()];

                        // Build lookup: (ap_mac, channel) → utilization
                        const lookup = new Map<string, number>();
                        bandItems.forEach((d: any) => { if (d.utilization_percent != null) lookup.set(`${d.ap_mac}:${d.channel}`, d.utilization_percent); });

                        return (
                          <div key={band} className="mb-6 last:mb-0">
                            <h3 className="text-sm font-medium mb-2 flex items-center gap-1.5">
                              <BandIcon band={band} />{getBandLabel(band)}
                            </h3>
                            <div className="overflow-x-auto">
                              <div className="inline-grid gap-px bg-border rounded-lg overflow-hidden" style={{ gridTemplateColumns: `140px repeat(${channels.length}, minmax(48px, 1fr))` }}>
                                {/* Header row */}
                                <div className="bg-muted px-2 py-1.5 text-xs font-medium text-muted-foreground">{t('AccessPointsPage.rfHealth.ap')}</div>
                                {channels.map(ch => (
                                  <div key={ch} className="bg-muted px-2 py-1.5 text-xs font-medium text-center text-muted-foreground">{t('AccessPointsPage.common.ch')} {ch}</div>
                                ))}
                                {/* AP rows */}
                                {aps.map(([mac, name]) => (
                                  <React.Fragment key={mac}>
                                    <div className="bg-background px-2 py-1.5 text-xs truncate max-w-[140px]" title={String(name)}>{name}</div>
                                    {channels.map(ch => {
                                      const util = lookup.get(`${mac}:${ch}`);
                                      const hasData = util !== undefined;
                                      const bg = !hasData
                                        ? 'bg-muted/30'
                                        : util > 80 ? 'bg-destructive' : util > 60 ? 'bg-degraded' : util > 40 ? 'bg-warning' : util > 20 ? 'bg-success/50' : 'bg-success';
                                      // The text takes each step's own foreground: white on the amber and orange steps was hard to read.
                                      const text = !hasData ? '' : util > 80 ? 'text-destructive-foreground' : util > 60 ? 'text-degraded-foreground' : util > 40 ? 'text-warning-foreground' : util > 20 ? 'text-foreground' : 'text-success-foreground';
                                      return (
                                        <div
                                          key={`${mac}:${ch}`}
                                          className={`${bg} ${text} px-1 py-1.5 text-xs text-center font-mono transition-colors`}
                                          title={hasData ? `${name} · ${t('AccessPointsPage.common.ch')} ${ch}: ${formatPercent(util)}` : t('AccessPointsPage.rfHealth.noData')}
                                        >
                                          {hasData ? `${formatPercent(util)}` : ''}
                                        </div>
                                      );
                                    })}
                                  </React.Fragment>
                                ))}
                              </div>
                            </div>
                            {/* Legend */}
                            <div className="flex items-center gap-3 mt-2 text-xs text-muted-foreground">
                              <span>{t('AccessPointsPage.rfHealth.low')}</span>
                              <div className="flex gap-px">
                                {[{ c: 'bg-success', l: '0-20%' }, { c: 'bg-success/50', l: '20-40%' }, { c: 'bg-warning', l: '40-60%' }, { c: 'bg-degraded', l: '60-80%' }, { c: 'bg-destructive', l: '80%+' }].map(s => (
                                  <div key={s.l} className={`${s.c} w-8 h-3 rounded-sm`} title={s.l} />
                                ))}
                              </div>
                              <span>{t('AccessPointsPage.rfHealth.high')}</span>
                            </div>
                          </div>
                        );
                      });
                    })()}
                  </CardContent>
                </Card>

                {/* Per-AP channel utilization table */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">{t('AccessPointsPage.rfHealth.utilizationByApTitle')}</CardTitle>
                    <CardDescription>{t('AccessPointsPage.rfHealth.utilizationByApDescription')}</CardDescription>
                  </CardHeader>
                  <CardContent>
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t('AccessPointsPage.rfHealth.ap')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rfHealth.colBand')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rfHealth.colChannel')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rfHealth.colWidth')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rfHealth.utilization')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rfHealth.interference')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rfHealth.noiseFloor')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rfHealth.clients')}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {channelUtilization.map((item: any, idx: number) => (
                          <TableRow key={`${item.ap_mac}-${item.band}-${idx}`}>
                            <TableCell className="font-medium">{item.ap_name || item.ap_mac}</TableCell>
                            <TableCell className="whitespace-nowrap">
                              <Badge variant="outline" className="text-xs">
                                <BandIcon band={item.band} />{getBandLabel(item.band)}
                              </Badge>
                            </TableCell>
                            <TableCell>{item.channel}</TableCell>
                            <TableCell className="whitespace-nowrap">{item.channel_width ? `${item.channel_width} MHz` : '-'}</TableCell>
                            <TableCell>
                              {item.utilization_percent == null ? <span className="text-sm text-muted-foreground">-</span> : (
                                <div className="flex items-center gap-2">
                                  <div className="w-16 bg-muted rounded-full h-2">
                                    <div
                                      className={`h-2 rounded-full ${item.utilization_percent > 70 ? 'bg-destructive' : item.utilization_percent > 40 ? 'bg-warning' : 'bg-success'}`}
                                      style={{ width: `${Math.min(item.utilization_percent, 100)}%` }}
                                    />
                                  </div>
                                  <span className="text-sm">{formatPercent(item.utilization_percent)}</span>
                                </div>
                              )}
                            </TableCell>
                            <TableCell>
                              <span className={cn('text-sm', loadTone(item.interference_percent, 15, 30))}>{percentOrDash(item.interference_percent)}</span>
                            </TableCell>
                            <TableCell className="whitespace-nowrap text-sm">{item.noise_floor_dbm != null ? `${item.noise_floor_dbm} dBm` : '-'}</TableCell>
                            <TableCell>{item.client_count ?? '-'}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </CardContent>
                </Card>
              </>
            )}
          </TabsContent>

          {/* ── Rogue APs Tab ────────────────────────────────────────── */}
          <TabsContent value="rogue-aps" className="space-y-4">
            {!controllerId && (
              <Card>
                <CardContent noOffset className="py-8 text-center text-muted-foreground">
                  {t('AccessPointsPage.rogueAps.noController')}
                </CardContent>
              </Card>
            )}
            {controllerId && rogueLoading && (
              <div className="flex items-center justify-center py-8">
                <RefreshCw className="h-6 w-6 animate-spin text-muted-foreground" />
              </div>
            )}
            {controllerId && !rogueLoading && rogueError && (
              <ControllerReadError
                error={rogueError}
                message={t('AccessPointsPage.rogueAps.loadError')}
                onRetry={() => refetchRogueAps()}
              />
            )}
            {controllerId && !rogueLoading && !rogueError && (!rogueAps || rogueAps.length === 0) && (
              <EmptyState
                icon={ShieldAlert}
                title={t('AccessPointsPage.rogueAps.noneTitle')}
                description={t('AccessPointsPage.rogueAps.noneDescription')}
              />
            )}
            {rogueAps && rogueAps.length > 0 && (
              <>
                {/* Summary cards */}
                <div className="grid gap-4 md:grid-cols-3">
                  <Card>
                    <CardContent noOffset>
                      <div className="text-2xl font-bold text-destructive">{(rogueAps || []).filter((r: any) => r.classification === 'rogue').length}</div>
                      <p className="text-sm text-muted-foreground">{t('AccessPointsPage.rogueAps.rogueApsLabel')}</p>
                    </CardContent>
                  </Card>
                  <Card>
                    <CardContent noOffset>
                      <div className="text-2xl font-bold text-warning">{(rogueAps || []).filter((r: any) => r.classification === 'neighbor').length}</div>
                      <p className="text-sm text-muted-foreground">{t('AccessPointsPage.rogueAps.neighborApsLabel')}</p>
                    </CardContent>
                  </Card>
                  <Card>
                    <CardContent noOffset>
                      <div className="text-2xl font-bold text-success">{(rogueAps || []).filter((r: any) => r.classification === 'known').length}</div>
                      <p className="text-sm text-muted-foreground">{t('AccessPointsPage.rogueAps.knownApsLabel')}</p>
                    </CardContent>
                  </Card>
                </div>

                {/* Rogue AP table */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">{t('AccessPointsPage.rogueAps.detectedTitle')}</CardTitle>
                    <CardDescription>{t('AccessPointsPage.rogueAps.detectedDescription')}</CardDescription>
                  </CardHeader>
                  <CardContent>
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t('AccessPointsPage.rogueAps.colClassification')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rogueAps.colBssid')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rogueAps.colSsid')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rogueAps.colChannel')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rogueAps.colBand')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rogueAps.colSignal')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rogueAps.colSecurity')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rogueAps.colDetectedBy')}</TableHead>
                          <TableHead>{t('AccessPointsPage.rogueAps.colLastSeen')}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {rogueAps.map((rogue: any, idx: number) => (
                          <TableRow key={`${rogue.mac_address}-${idx}`}>
                            <TableCell>
                              <Badge variant={
                                rogue.classification === 'rogue' ? 'destructive' :
                                rogue.classification === 'neighbor' ? 'secondary' : 'outline'
                              }>
                                {['rogue', 'neighbor', 'known'].includes(rogue.classification)
                                  ? t(`AccessPointsPage.rogueAps.classification.${rogue.classification}`)
                                  : !rogue.classification || rogue.classification === 'unknown'
                                    ? t('AccessPointsPage.common.unknownLower')
                                    : rogue.classification}
                              </Badge>
                            </TableCell>
                            <TableCell className="font-mono text-xs">{rogue.mac_address}</TableCell>
                            <TableCell>{rogue.ssid || <span className="text-muted-foreground italic">{t('AccessPointsPage.rogueAps.hidden')}</span>}</TableCell>
                            <TableCell>{rogue.channel || '-'}</TableCell>
                            <TableCell className="whitespace-nowrap">
                              {rogue.band && <Badge variant="outline" className="text-xs">{getBandLabel(rogue.band)}</Badge>}
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              <span className={`font-medium ${(rogue.signal || -100) > -50 ? 'text-success' : (rogue.signal || -100) > -70 ? 'text-warning' : 'text-destructive'}`}>
                                {rogue.signal != null ? `${rogue.signal} dBm` : '-'}
                              </span>
                            </TableCell>
                            <TableCell className="text-xs">{rogue.security || '-'}</TableCell>
                            <TableCell className="text-xs">{rogue.detecting_ap_name || rogue.detecting_ap_mac || '-'}</TableCell>
                            <TableCell className="min-w-32 text-xs">{rogue.last_seen ? formatDateTime(new Date(rogue.last_seen)) : '-'}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </CardContent>
                </Card>
              </>
            )}
          </TabsContent>

          {/* ── Radio Settings Tab ───────────────────────────────────── */}
          <TabsContent value="radio-settings" className="space-y-4">
            {!controllerId && (
              <Card>
                <CardContent noOffset className="py-8 text-center text-muted-foreground">
                  {t('AccessPointsPage.radioSettings.noController')}
                </CardContent>
              </Card>
            )}
            {controllerId && radioSettingsLoading && (
              <div className="flex items-center justify-center py-8">
                <RefreshCw className="h-6 w-6 animate-spin text-muted-foreground" />
              </div>
            )}
            {controllerId && !radioSettingsLoading && radioSettingsError && (
              <ControllerReadError
                error={radioSettingsError}
                message={t('AccessPointsPage.radioSettings.loadError')}
                onRetry={() => refetchRadioSettings()}
              />
            )}
            {controllerId && !radioSettingsLoading && !radioSettingsError && !hasRadioSettings && (
              <EmptyState
                icon={Sliders}
                title={t('AccessPointsPage.radioSettings.noneTitle')}
                description={t('AccessPointsPage.radioSettings.noneDescription')}
              />
            )}
            {radioSettings && hasRadioSettings && (
              <>
              {radioSite && (
                <p className="text-sm text-muted-foreground">
                  {t('AccessPointsPage.radioSettings.shownSite', { name: radioSite.name || radioSite.id })}
                </p>
              )}
              <div className="grid gap-4 md:grid-cols-2">
                {/* Display radio settings as read-only cards per band */}
                {Object.entries(radioSettings).map(([key, value]: [string, any]) => {
                  // Each key might be a band identifier or a general setting
                  if (typeof value !== 'object' || value === null) {
                    return (
                      <Card key={key}>
                        <CardContent noOffset>
                          <div className="flex justify-between items-center">
                            <span className="text-sm text-muted-foreground">{fieldLabel(t, key)}</span>
                            <span className="font-medium">{typeof value === 'boolean' ? (value ? t('AccessPointsPage.common.enabled') : t('AccessPointsPage.common.disabled')) : formatValue(value)}</span>
                          </div>
                        </CardContent>
                      </Card>
                    );
                  }
                  // Band-level settings
                  return (
                    <Card key={key} className="col-span-1">
                      <CardHeader className="pb-2">
                        <CardTitle className="text-base flex items-center gap-2">
                          <Sliders className="h-4 w-4" />
                          {getBandLabel(key) !== key ? getBandLabel(key) : keyLabel(key)}
                        </CardTitle>
                      </CardHeader>
                      <CardContent>
                        <dl className="space-y-2 text-sm">
                          {Object.entries(value).map(([settingKey, settingVal]: [string, any]) => (
                            <div key={settingKey} className="flex justify-between">
                              <dt className="text-muted-foreground">{fieldLabel(t, settingKey)}</dt>
                              <dd className="font-medium">
                                {typeof settingVal === 'boolean'
                                  ? (settingVal ? <Badge variant="default" className="text-xs">{t('AccessPointsPage.common.enabled')}</Badge> : <Badge variant="secondary" className="text-xs">{t('AccessPointsPage.common.disabled')}</Badge>)
                                  : formatValue(settingVal)
                                }
                              </dd>
                            </div>
                          ))}
                        </dl>
                      </CardContent>
                    </Card>
                  );
                })}
              </div>
              </>
            )}
          </TabsContent>
        </Tabs>

        {/* ── Rename Dialog ────────────────────────────────────────────── */}
        <Dialog open={renameDialogOpen} onOpenChange={setRenameDialogOpen}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>{t('AccessPointsPage.renameDialog.title')}</DialogTitle>
              <DialogDescription>{t('AccessPointsPage.renameDialog.description')}</DialogDescription>
            </DialogHeader>
            <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); renameMutation.mutate({ apId: selectedAP.id, name: renameName }); }}>
            <div className="py-4">
              <Label htmlFor="ap-name">{t('AccessPointsPage.renameDialog.nameLabel')}</Label>
              <Input
                id="ap-name"
                value={renameName}
                onChange={(e) => setRenameName(e.target.value)}
                placeholder={t('AccessPointsPage.renameDialog.namePlaceholder')}
              />
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setRenameDialogOpen(false)}>{t('AccessPointsPage.common.cancel')}</Button>
              <Button
                type="submit"
                disabled={!renameName.trim() || renameMutation.isPending}
              >
                {renameMutation.isPending ? t('AccessPointsPage.common.saving') : t('AccessPointsPage.common.save')}
              </Button>
            </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>

        {/* ── Radio Config Dialog ──────────────────────────────────────── */}
        <Dialog open={radioDialogOpen} onOpenChange={setRadioDialogOpen}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>{t('AccessPointsPage.radioDialog.title', { band: editingRadio ? getBandLabel(editingRadio.band) : '' })}</DialogTitle>
              <DialogDescription>{t('AccessPointsPage.radioDialog.description')}</DialogDescription>
            </DialogHeader>
            <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); if (editingRadio && selectedAP) {
                    updateRadioMutation.mutate({
                      apId: selectedAP.id,
                      band: getCanonicalBand(editingRadio.band),
                      data: radioChanges,
                    });
                  } }}>
            {editingRadio && (
              <div className="space-y-4 py-4">
                <div>
                  <Label>{t('AccessPointsPage.radio.channel')}</Label>
                  <Select
                    value={editingRadio.channel == null ? '' : String(editingRadio.channel)}
                    onValueChange={(v) => setEditingRadio({ ...editingRadio, channel: parseInt(v) })}
                  >
                    <SelectTrigger aria-label={t('AccessPointsPage.radio.channel')}>
                      <SelectValue placeholder="-" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="0">{t('AccessPointsPage.common.auto')}</SelectItem>
                      {radioChannels.map(ch => (
                        <SelectItem key={ch} value={String(ch)}>{t('AccessPointsPage.radioDialog.channelOption', { ch })}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <Label>{t('AccessPointsPage.radioDialog.txPowerLabel')}</Label>
                  <IntegerInput aria-label={t('AccessPointsPage.radioDialog.txPowerLabel')}
                    value={editingRadio.tx_power}
                    onValueChange={(n) => setEditingRadio({ ...editingRadio, tx_power: n })}
                    min={1}
                    max={30}
                  />
                </div>
              </div>
            )}
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setRadioDialogOpen(false)}>{t('AccessPointsPage.common.cancel')}</Button>
              <Button
                type="submit"
                disabled={updateRadioMutation.isPending || Object.keys(radioChanges).length === 0}
              >
                {updateRadioMutation.isPending ? t('AccessPointsPage.common.applying') : t('AccessPointsPage.common.apply')}
              </Button>
            </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>

        {/* ── Confirm Dialog ───────────────────────────────────────────── */}
        <Dialog open={confirmDialogOpen} onOpenChange={setConfirmDialogOpen}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>
                {confirmAction?.action === 'reboot' && t('AccessPointsPage.confirm.rebootTitle')}
                {confirmAction?.action === 'upgrade' && t('AccessPointsPage.confirm.upgradeTitle')}
                {confirmAction?.action === 'forget' && t('AccessPointsPage.confirm.forgetTitle')}
              </DialogTitle>
              <DialogDescription>
                {confirmAction?.action === 'reboot' && t('AccessPointsPage.confirm.rebootDescription', { name: confirmAction.apName })}
                {confirmAction?.action === 'upgrade' && t('AccessPointsPage.confirm.upgradeDescription', { name: confirmAction.apName })}
                {confirmAction?.action === 'forget' && t('AccessPointsPage.confirm.forgetDescriptionDetail', { name: confirmAction.apName })}
              </DialogDescription>
            </DialogHeader>
            <DialogFooter>
              <Button variant="outline" onClick={() => setConfirmDialogOpen(false)}>{t('AccessPointsPage.common.cancel')}</Button>
              <Button
                variant={confirmAction?.action === 'forget' ? 'destructive' : 'default'}
                onClick={handleConfirmAction}
              >
                {confirmAction?.action === 'reboot' && t('AccessPointsPage.actions.reboot')}
                {confirmAction?.action === 'upgrade' && t('AccessPointsPage.actions.upgrade')}
                {confirmAction?.action === 'forget' && t('AccessPointsPage.actions.forget')}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
    );
  }

  // ════════════════════════════════════════════════════════════════════════════
  // AP List View
  // ════════════════════════════════════════════════════════════════════════════

  const statusLabel = (status: string) =>
    ['online', 'offline', 'adopting', 'degraded', 'provisioning'].includes(status) ? t(`AccessPointsPage.status.${status}`) : statusText(t, status);
  const statusVariant = (status: string): 'success' | 'destructive' | 'warning' | 'secondary' =>
    status === 'online' ? 'success' : status === 'offline' ? 'destructive' : status === 'degraded' || status === 'adopting' || status === 'provisioning' ? 'warning' : 'secondary';
  const apColumns: DataTableColumn<AccessPointSummary>[] = [
    {
      id: 'name',
      header: t('AccessPointsPage.list.columns.name'),
      accessorFn: (ap) => ap.name ?? '',
      cell: (ap) => (
        <div className="flex items-center gap-2.5 min-w-0">
          <span className={cn('h-2 w-2 shrink-0 rounded-full', getStatusColor(ap.status))} aria-hidden="true" />
          <div className="min-w-0">
            <div className="font-medium truncate max-w-[16rem]" title={ap.name}>{ap.name}</div>
            <div title={ap.model || '-'} className="text-xs text-muted-foreground truncate max-w-[16rem]">{ap.model || '-'}</div>
          </div>
        </div>
      ),
    },
    {
      id: 'status',
      header: t('AccessPointsPage.list.columns.status'),
      accessorFn: (ap) => ap.status ?? '',
      cell: (ap) => <Badge variant={statusVariant(ap.status)} className="text-xs whitespace-nowrap">{statusLabel(ap.status)}</Badge>,
    },
    {
      id: 'ip',
      header: t('AccessPointsPage.list.columns.ip'),
      accessorFn: (ap) => ap.ip_address ?? '',
      cell: (ap) => <span className="font-mono text-xs">{ap.ip_address || '-'}</span>,
    },
    {
      id: 'mac',
      header: t('AccessPointsPage.list.columns.mac'),
      accessorFn: (ap) => ap.mac_address ?? '',
      cell: (ap) => <span className="font-mono text-xs text-muted-foreground">{ap.mac_address || '-'}</span>,
    },
    {
      id: 'site',
      header: t('AccessPointsPage.list.columns.site'),
      accessorFn: (ap) => ap.site_name ?? '',
      cell: (ap) => <span className="text-sm whitespace-nowrap">{ap.site_name || '-'}</span>,
    },
    {
      id: 'radios',
      header: t('AccessPointsPage.list.columns.radios'),
      sortable: false,
      cell: (ap) => ap.radios && ap.radios.length > 0 ? (
        <div className="flex gap-1">
          {ap.radios.map((r) => (
            <Badge key={r.band} variant="outline" className="text-[10px] gap-1 whitespace-nowrap">
              <BandIcon band={r.band} />{getBandLabel(r.band)} {t('AccessPointsPage.common.ch')} {r.channel === 0 ? t('AccessPointsPage.common.auto') : r.channel ?? '-'}
            </Badge>
          ))}
        </div>
      ) : <span className="text-muted-foreground">-</span>,
    },
    {
      id: 'clients',
      header: t('AccessPointsPage.list.columns.clients'),
      accessorFn: (ap) => ap.clients ?? -1,
      align: 'right',
      cell: (ap) => <span className="font-medium">{ap.clients ?? '-'}</span>,
    },
    {
      id: 'uptime',
      header: t('AccessPointsPage.list.columns.uptime'),
      accessorFn: (ap) => ap.uptime ?? 0,
      align: 'right',
      cell: (ap) => <span className="text-sm">{formatUptime(ap.uptime)}</span>,
    },
    {
      id: 'actions',
      header: <span className="sr-only">{t('AccessPointsPage.list.columns.actions')}</span>,
      sortable: false,
      cell: (ap) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild onClick={(e) => e.stopPropagation()}>
            <Button variant="ghost" size="sm" className="h-8 w-8 p-0" aria-label={t('AccessPointsPage.list.actionsFor', { name: ap.name })}>
              <MoreVertical className="h-4 w-4" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" onClick={(e) => e.stopPropagation()}>
            <DropdownMenuItem onClick={() => selectAP(ap)}>
              <Eye className="mr-2 h-4 w-4" />
              {t('AccessPointsPage.actions.viewDetails')}
            </DropdownMenuItem>
            <DropdownMenuItem disabled={!mayWriteAt('network:write', ap.site_id) || locateMutation.isPending} onClick={() => locateMutation.mutate(ap.id)}>
              <Locate className="mr-2 h-4 w-4" />
              {t('AccessPointsPage.actions.locate')}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem disabled={!mayWriteAt('network:write', ap.site_id)} onClick={() => openConfirmDialog('reboot', ap.id, ap.name)}>
              <RotateCw className="mr-2 h-4 w-4" />
              {t('AccessPointsPage.actions.reboot')}
            </DropdownMenuItem>
            <DropdownMenuItem disabled={!mayWriteAt('firmware:upgrade', ap.site_id)} onClick={() => openConfirmDialog('upgrade', ap.id, ap.name)}>
              <ArrowUpCircle className="mr-2 h-4 w-4" />
              {t('AccessPointsPage.actions.upgrade')}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem className="text-destructive" disabled={!mayWriteAt('network:write', ap.site_id, 'admin')} onClick={() => openConfirmDialog('forget', ap.id, ap.name)}>
              <Trash2 className="mr-2 h-4 w-4" />
              {t('AccessPointsPage.actions.forget')}
            </DropdownMenuItem>
            <RightsNote
              inMenu
              show={(mayWrite || mayUpgrade) && !(mayWriteAt('firmware:upgrade', ap.site_id) && mayWriteAt('network:write', ap.site_id, 'admin'))}
            />
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        icon={Radio}
        title={t('AccessPointsPage.header.title')}
        description={t('AccessPointsPage.header.description')}
        onRefresh={() => refetchAPs()}
        refreshing={apLoading}
        secondaryActions={[{ label: t('AccessPointsPage.header.export'), icon: Download, onClick: handleExport, disabled: filteredAPs.length === 0 }]}
      />

      <ViewOnlyNote show={!mayWrite && !mayUpgrade} />

      <StatsGrid
        columns={4}
        isLoading={apLoading}
        unavailable={!!apError && !accessPoints}
        stats={[
          {
            title: t('AccessPointsPage.stats.totalApsTitle'),
            value: stats.total,
            icon: Wifi,
            variant: 'primary',
            description: t('AccessPointsPage.stats.totalApsDescription'),
          },
          {
            title: t('AccessPointsPage.stats.onlineTitle'),
            value: stats.online,
            icon: CheckCircle,
            variant: 'success',
            description: stats.total > 0 ? t('AccessPointsPage.stats.onlineDescription', { pct: Math.round((stats.online / stats.total) * 100) }) : t('AccessPointsPage.stats.noAps'),
          },
          {
            title: t('AccessPointsPage.stats.offlineTitle'),
            value: stats.offline,
            icon: WifiOff,
            variant: 'destructive',
            description: t('AccessPointsPage.stats.offlineDescription'),
          },
          {
            title: t('AccessPointsPage.stats.totalClientsTitle'),
            value: stats.clients,
            icon: Users,
            variant: 'info',
            description: t('AccessPointsPage.stats.totalClientsDescription'),
          },
        ]}
      />

      <PageToolbar>
        <SearchBar
          placeholder={t('AccessPointsPage.list.searchPlaceholder')}
          value={searchQuery}
          resultCount={filteredAPs.length}
          onChange={setSearchQuery}
          className="w-full sm:w-auto"
        />
        <Select value={siteFilter} onValueChange={setSiteFilter}>
          <SelectTrigger aria-label={t('common:filterLabels.site')} className="w-full sm:w-auto sm:min-w-[180px] sm:max-w-[280px]">
            <SelectValue placeholder={t('AccessPointsPage.list.allSitesPlaceholder')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('AccessPointsPage.list.allSites')}</SelectItem>
            {uniqueSites.map((s) => (
              <SelectItem key={s.id} value={s.id}>{s.name}</SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={statusFilter} onValueChange={setStatusFilter}>
          <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-full sm:w-auto sm:min-w-[160px] sm:max-w-[280px]">
            <SelectValue placeholder={t('AccessPointsPage.list.allStatusesPlaceholder')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('AccessPointsPage.list.allStatuses')}</SelectItem>
            {['online', 'offline', 'degraded', 'adopting', 'provisioning', 'adoption_failed', 'unknown'].map((status) => (
              <SelectItem key={status} value={status}>{statusLabel(status)}</SelectItem>
            ))}
          </SelectContent>
        </Select>
        {(searchQuery || siteFilter !== 'all' || statusFilter !== 'all') && (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setSearchQuery('');
              setSiteFilter('all');
              setStatusFilter('all');
            }}
          >
            {t('AccessPointsPage.list.clearFilters')}
          </Button>
        )}
      </PageToolbar>

      {/* AP List: one compact row per access point, so a large fleet can be
          scanned and sorted; the row opens the access point. */}
      <DataTable<AccessPointSummary>
        data={filteredAPs}
        searchQuery={searchQuery}
        columns={apColumns}
        isLoading={apLoading}
        error={apError}
        onRetry={() => { void refetchAPs(); }}
        searchable={false}
        density="compact"
        itemName={t('AccessPointsPage.list.itemName')}
        getRowLabel={(ap) => ap.name || ap.mac_address}
        onRowClick={(ap) => selectAP(ap)}
        skeletonRows={6}
        emptyState={searchQuery ? (
          <NoResultsState searchQuery={searchQuery} onClear={() => setSearchQuery('')} />
        ) : siteFilter !== 'all' || statusFilter !== 'all' ? (
          <NoResultsState onClear={() => { setSiteFilter('all'); setStatusFilter('all'); }} />
        ) : (
          <EmptyState
            icon={Wifi}
            title={t('AccessPointsPage.list.emptyTitle')}
            description={t('AccessPointsPage.list.emptyDescription')}
          />
        )}
      />

      {/* ── Confirm Dialog (List level) ──────────────────────────────────── */}
      <Dialog open={confirmDialogOpen} onOpenChange={setConfirmDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {confirmAction?.action === 'reboot' && t('AccessPointsPage.confirm.rebootTitle')}
              {confirmAction?.action === 'upgrade' && t('AccessPointsPage.confirm.upgradeTitle')}
              {confirmAction?.action === 'forget' && t('AccessPointsPage.confirm.forgetTitle')}
            </DialogTitle>
            <DialogDescription>
              {confirmAction?.action === 'reboot' && t('AccessPointsPage.confirm.rebootDescription', { name: confirmAction.apName })}
              {confirmAction?.action === 'upgrade' && t('AccessPointsPage.confirm.upgradeDescription', { name: confirmAction.apName })}
              {confirmAction?.action === 'forget' && t('AccessPointsPage.confirm.forgetDescription', { name: confirmAction.apName })}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setConfirmDialogOpen(false)}>{t('AccessPointsPage.common.cancel')}</Button>
            <Button
              variant={confirmAction?.action === 'forget' ? 'destructive' : 'default'}
              onClick={handleConfirmAction}
            >
              {confirmAction?.action === 'reboot' && t('AccessPointsPage.actions.reboot')}
              {confirmAction?.action === 'upgrade' && t('AccessPointsPage.actions.upgrade')}
              {confirmAction?.action === 'forget' && t('AccessPointsPage.actions.forget')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
