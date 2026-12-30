// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Discovery Page
 * =============================
 *
 * Complete device discovery interface with:
 * - Network subnet scanning (target-based, 4-phase async pipeline)
 * - Controller-based discovery (via adapters)
 * - Agent-based deep scanning (L2/L3 OS-level probes)
 * - Live scan progress with phases
 * - Discovered device cards with fingerprinting
 * - Driver matching & device adoption (3-step wizard)
 * - Bulk adopt selected devices
 * - Scan history panel
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { statusText } from '@/lib/statusText';
import { useParams, useNavigate } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Radar,
  RefreshCw,
  Server,
  CheckCircle,
  Clock,
  AlertTriangle,
  Loader2,
  Play,
  Square,
  Network,
  Globe,
  Fingerprint,
  Zap,
  Settings,
  Grid3X3,
  List,
  Bot,
  CheckSquare,
  X,
  Search,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Skeleton } from '@/components/ui/skeleton';
import { Input } from '@/components/ui/input';
import { SearchBar } from '@/components/ui/search-bar';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Checkbox } from '@/components/ui/checkbox';
import {
  sitePickerQuery,
  discoveryApi,
  agentsApi,
  type ScanRequest,
  type ScanProgress as ScanProgressType,
  type DiscoveredDevice as ApiDiscoveredDevice,
  type ScanResults,
  type Driver,
  type AgentSummary,
  getApiErrorMessage,
} from '@/lib/api';
import { isNotFoundError } from '@/lib/api/errors';
import { everyController } from '@/lib/api/everyRow';
import { forgetDeviceLists } from '@/lib/api/deviceLists';
import { useWebSocket } from '@/hooks/useWebSocket';
import { useWebSocketStore } from '@/stores';
import { useToast } from '@/hooks/use-toast';
import { cn } from '@/lib/utils';
import { textMatches } from '@/lib/search';
import { PageHeader } from '@/components/layout';
import { useMayWrite, useMayWriteAt, useWritableSites, ViewOnlyNote } from '@/components/auth/writeAccess';
import { EmptyState, ErrorState, FailedRead, InlineErrorBanner } from '@/components/ui/empty-state';
import { StatusBadge, type StatusVariant } from '@/components/ui/status-indicator';
import { TypeBadge, typeLabel, typeTone, vendorLabel } from '@/components/ui/type-badge';
import { useSiteStore } from '@/stores/siteStore';

// Sub-components
import {
  ScanWizard,
  ScanProgress,
  DiscoveredDeviceCard,
  AdoptDeviceDialog,
  DeviceDetailsDialog,
  DiscoveryStats,
  ScanHistoryPanel,
} from '@/components/discovery';
import type { DiscoveredDevice } from '@/components/discovery/DiscoveredDeviceCard';
import { isKnownHost, knownDevicesQuery } from '@/components/discovery/knownDevices';
import { SCAN_HISTORY_KEY } from '@/components/discovery/useScanHistory';
import { deviceTypeText } from '@/components/discovery/driverText';
import { adoptFailures } from '@/components/discovery/adoptFailures';
import { adoptHosts } from '@/components/discovery/adoptHosts';
import { isManagedUnderVoip, isPbxPair } from '@/lib/pbxPair';
import { AgentDiscoveriesTab } from '@/components/discovery/AgentDiscoveriesTab';
import { TopologyDiscoveryTab } from '@/components/discovery/TopologyDiscoveryTab';
import { formatDateTime } from '@/lib/formatLocale';
import { formatUnit } from '@/lib/duration';
import { wholeList } from '@/lib/api/readAllPages';
import { useViewPreference } from '@/hooks/useViewPreference';

// ─────────────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────────────

// Mirrors ControllerResponse. This used to read `type`, which the API does not
// send (it is `controller_type`): the Type column was blank, and searching for
// a controller that did not match by name or host threw on
// `undefined.toLowerCase()` and crashed the page.
interface ControllerItem {
  id: string;
  name: string;
  controller_type: string;
  host: string;
  status: string;
  site_id: string;
  site_name?: string;
  last_sync: string | null;
  is_active?: boolean;
  config?: Record<string, unknown> | null;
}

/** The server starts nothing on a disabled one or on a Grandstream entry, so no event comes: the page waited for good. */
const canDiscover = (c: ControllerItem) => c.is_active !== false && !isManagedUnderVoip(c);

function controllerStatusVariant(status: string): StatusVariant {
  switch (status) {
    case 'connected':
      return 'connected';
    case 'syncing':
      return 'syncing';
    case 'error':
    case 'unreachable':
      return 'error';
    case 'disconnected':
      return 'disconnected';
    default:
      return 'unknown';
  }
}

interface SiteItem {
  id: string;
  name: string;
  subnets?: Array<{ cidr: string; name?: string }>;
}

type DiscoveryTab = 'network' | 'controllers' | 'agent' | 'discovered' | 'topology';


// ─────────────────────────────────────────────────────────────────────
// Helpers: convert API device shape → component device shape
// ─────────────────────────────────────────────────────────────────────

function toComponentDevice(d: ApiDiscoveredDevice, known: boolean): DiscoveredDevice {
  return {
    ip: d.ip_address,
    mac: d.mac_address,
    hostname: d.hostname,
    vendor: d.vendor,
    device_type: d.device_type,
    open_ports: d.open_ports,
    // 0 to 100. The scan sends 0 for what it did not judge, which read as "Low match" on every host without a driver.
    confidence: d.vendor_confidence || d.device_type_confidence || undefined,
    driver_match: d.driver_match
      ? {
          driver_id: d.driver_match.driver_id,
          driver_name: d.driver_match.driver_name,
          confidence: Math.round(d.driver_match.confidence * 100),
          reasons: d.driver_match.match_reasons,
          is_manageable: d.is_manageable,
        }
      : undefined,
    is_adopted: known,
    status: known ? 'adopted' : d.driver_match ? 'matched' : 'new',
    fingerprint: (d as any).fingerprint_data as Record<string, unknown> | undefined,
  };
}

// ─────────────────────────────────────────────────────────────────────
// Main Page Component
// ─────────────────────────────────────────────────────────────────────

export default function DiscoveryPage() {
  const { t } = useTranslation(['discovery', 'controllers']);
  const queryClient = useQueryClient();
  const { toast } = useToast();
  // The server's own rules (discovery.py): an operator scans, adopting what a scan found takes more.
  const mayScan = useMayWrite('discovery:run');
  const mayAdopt = useMayWrite('discovery:write');
  const mayWriteAt = useMayWriteAt();
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // Active tab · URL-driven
  const navigate = useNavigate();
  const { tab: urlTab } = useParams<{ tab?: string }>();
  const DISCOVERY_TABS = ['network', 'controllers', 'agent', 'discovered', 'topology'] as const;
  const activeTab: DiscoveryTab = DISCOVERY_TABS.includes(urlTab as any) ? (urlTab as DiscoveryTab) : 'network';
  const setActiveTab = (v: DiscoveryTab) => navigate(v === 'network' ? '/discovery' : `/discovery/${v}`, { replace: true });

  // ── Network Scan State ──
  const [scanTargets, setScanTargets] = useState('');
  const [scanPorts] = useState('22,23,80,443,554,8080,8443');
  const [probeServices, setProbeServices] = useState(true);
  const [resolveHostnames, setResolveHostnames] = useState(true);
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  // The site the running or finished scan was started for: the wizard may pick another one than the header's.
  const [scanSiteId, setScanSiteId] = useState<string | null>(null);
  const [scanProgress, setScanProgress] = useState<ScanProgressType | null>(null);
  const [scanResults, setScanResults] = useState<(ScanResults & { errors?: string[] }) | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const progressPollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  // Cleanup interval on unmount to prevent memory leaks
  useEffect(() => {
    return () => {
      if (progressPollRef.current) {
        clearInterval(progressPollRef.current);
        progressPollRef.current = null;
      }
    };
  }, []);

  // ── Controller Discovery State ──
  const [selectedController, setSelectedController] = useState<string>('all');
  const [controllerDiscoveryStatus, setControllerDiscoveryStatus] = useState<
    'idle' | 'running' | 'completed' | 'failed'
  >('idle');
  const [controllerProgressMsg, setControllerProgressMsg] = useState('');
  // The discovery that was started here: the controllers that have not answered yet, and the names of those that failed.
  const ownRun = useRef<{ waiting: Map<string, string>; failed: string[] } | null>(null);
  // The controller that is being read now.
  const [readingController, setReadingController] = useState<string | null>(null);
  const [controllerStats, setControllerStats] = useState<{
    totalDevices: number;
    newDevices: number;
    updatedDevices: number;
    failedControllers: number;
  } | null>(null);

  // ── Wizard / View State ──
  const [wizardOpen, setWizardOpen] = useState(false);
  const wizardButton = useRef<HTMLButtonElement>(null);
  const [viewMode, setViewMode] = useViewPreference('discovery', 'grid', ['grid', 'list'] as const);
  const [searchQuery, setSearchQuery] = useState('');
  const [controllerSearch, setControllerSearch] = useState('');

  // ── Device Dialogs ──
  const [selectedDevice, setSelectedDevice] = useState<DiscoveredDevice | null>(null);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [adoptOpen, setAdoptOpen] = useState(false);
  const [adoptDevice, setAdoptDevice] = useState<DiscoveredDevice | null>(null);

  // ── Bulk selection ──
  const [selectionMode, setSelectionMode] = useState(false);
  const [selectedDevices, setSelectedDevices] = useState<Set<string>>(new Set());

  // ── Agent scan state ──
  const [agentScanTarget, setAgentScanTarget] = useState('');
  const [agentTaskId, setAgentTaskId] = useState<string | null>(null);
  const [selectedAgentId, setSelectedAgentId] = useState<string>('');

  // ── Data fetching ──
  const { data: sitesData, isError: isErrorSites } = useQuery(sitePickerQuery);
  const sites: SiteItem[] = useMemo(() => sitesData?.items ?? [], [sitesData?.items]);
  const writableSites = useWritableSites(sites);
  // What a scan found is added to the site it was started for.
  const adoptSiteId = scanSiteId ?? selectedSiteId ?? '';
  const adoptSiteName = sites.find((s) => s.id === adoptSiteId)?.name;
  // The server adds no device without its site: with "All sites" in the header there is none yet.
  const mayAdoptFound = !!adoptSiteId && mayWriteAt('discovery:write', adoptSiteId);

  const {
    data: controllersData,
    isLoading: controllersLoading,
    isError: isErrorControllers,
    error: controllersError,
    refetch: refetchControllers,
  } = useQuery({
    // Those of every site: the wizard may choose another one than the header's.
    queryKey: ['controllers', { siteId: null }],
    queryFn: () => everyController<ControllerItem>(),
  });
  // The entry of a PBX has no login, so there is nothing to discover from it.
  const allControllers: ControllerItem[] = (controllersData?.items || []).filter((c) => !isPbxPair(c));
  const controllers = selectedSiteId ? allControllers.filter((c) => c.site_id === selectedSiteId) : allControllers;

  const { data: driversData, isError: isErrorDrivers } = useQuery({
    queryKey: ['discovery-drivers', { siteId: selectedSiteId }],
    queryFn: async () => {
      const response = await discoveryApi.listDrivers();
      return response.data;
    },
  });
  const drivers: Driver[] = Array.isArray(driversData) ? driversData : [];

  // Online agents for the Agent Scan tab. The /discovery/agent-scan endpoint
  // requires a real, online RemoteAgent UUID (it 422s on a missing/unknown id
  // and 400s if the agent isn't online), so we list online agents, scoped to
  // the selected site when one is active, and let the operator pick one.
  const agentsQuery = useQuery({
    queryKey: ['discovery-online-agents', { siteId: selectedSiteId }],
    queryFn: async () => {
      const params: { status: string; per_page: number; site_id?: string } = {
        status: 'online',
        per_page: 200,
      };
      if (selectedSiteId) params.site_id = selectedSiteId;
      return (await wholeList<AgentSummary>(200, (_offset, page) => agentsApi.list({ ...params, page }))).data;
    },
    refetchInterval: 30000,
  });
  const { data: agentsData, isLoading: agentsLoading } = agentsQuery;
  const onlineAgents: AgentSummary[] = useMemo(() => agentsData?.items ?? [], [agentsData?.items]);

  // Keep the selected agent valid: clear the selection if the chosen agent
  // drops offline / out of the (possibly site-filtered) list.
  useEffect(() => {
    if (selectedAgentId && !onlineAgents.some((a) => a.id === selectedAgentId)) {
      setSelectedAgentId('');
    }
  }, [onlineAgents, selectedAgentId]);

  // ── WebSocket for real-time updates ──
  const wsStatus = useWebSocketStore((s) => s.connectionStatus);
  useWebSocket({
    enabled: true,
    // Page-scoped secondary socket: only needs discovery progress. Scope the
    // subscription to discovery.* and suppress global window-event dispatches so
    // it doesn't double-fire camera/vpn/pbx toasts the App-wide socket already
    // handles.
    subscriptions: ['discovery.*', 'device.*', 'controller.*'],
    dispatchWindowEvents: false,
    onMessage: (msg: any) => {
      // The production WS forwarder wraps every bus event as
      // {type:'event', event:{event_type, payload, ...}} (websocket.py
      // register_event_bus_forwarder + Event.to_dict). Unwrap that envelope
      // before branching, the old flat {event_type, data} read never matched,
      // so the whole controller-discovery realtime layer was dead.
      const inner = msg?.type === 'event' ? msg.event : msg;
      const eventType: string = inner?.event_type ?? inner?.type ?? '';
      const payload = inner?.payload ?? {};

      const id: string = payload?.controller_id ?? '';
      const own = ownRun.current;
      if (eventType === 'discovery.started') {
        // While an own one runs, a scheduled one of another controller is not a part of it.
        if (own && !own.waiting.has(id)) return;
        setControllerDiscoveryStatus('running');
        setReadingController(id);
        setControllerProgressMsg(
          t('DiscoveryPage.ws.discovering', {
            target: payload?.controller_name || t('DiscoveryPage.ws.devices'),
          }),
        );
        // No 'discovery.progress' branch: the backend never published that
        // name. Controller discovery emits started -> completed/failed only,
        // and per-scan progress arrives as 'discovery.scan_progress', handled
        // below. The old branch read payload.message from an event that could
        // not arrive, so the interim message was always the started text.
      } else if (eventType === 'discovery.completed' || eventType === 'discovery.failed') {
        const failed = eventType === 'discovery.failed';
        if (!failed) {
          queryClient.invalidateQueries({ queryKey: ['controllers'] });
          queryClient.invalidateQueries({ queryKey: ['devices'] });
        }
        if (own && !own.waiting.delete(id)) return;
        // One event for each controller, with the counts of `_discover_devices_for_controller_impl` (tasks/discovery.py).
        const s = payload?.stats ?? {};
        setControllerStats((sum) => ({
          totalDevices: ((own && sum?.totalDevices) || 0) + (s.devices_discovered ?? 0),
          newDevices: ((own && sum?.newDevices) || 0) + (s.devices_created ?? 0),
          updatedDevices: ((own && sum?.updatedDevices) || 0) + (s.devices_updated ?? 0),
          failedControllers: ((own && sum?.failedControllers) || 0) + (failed ? 1 : 0),
        }));
        // By name: the error of the event is a code. The reason is on the controller's page.
        const names = [...(own?.failed ?? []), ...(failed ? [payload?.controller_name || id] : [])];
        if (own) own.failed = names;
        setControllerProgressMsg(names.length > 0 ? t('DiscoveryPage.ws.failedOn', { names: names.join(', ') }) : '');
        setReadingController(null);
        if (own && own.waiting.size > 0) return;
        ownRun.current = null;
        setControllerDiscoveryStatus(names.length > 0 ? 'failed' : 'completed');
      } else if (eventType === 'discovery.scan_progress') {
        const d = payload;
        if (d?.scan_id && d.scan_id === activeScanId) {
          setScanProgress((prev: any) => ({
            ...prev,
            scan_id: d.scan_id,
            status: d.status,
            current_phase: d.phase,
            progress_pct: d.progress_pct ?? prev?.progress_pct ?? 0,
            discovered_hosts: d.discovered,
            total_hosts: d.total,
            devices_found: d.discovered,
          }));
        }
      }
    },
  });

  // ── Progress polling for network scans ──
  const startProgressPolling = useCallback(
    (scanId: string) => {
      if (progressPollRef.current) clearInterval(progressPollRef.current);
      let missing = 0;
      let asking = false;
      progressPollRef.current = setInterval(async () => {
        if (asking) return;
        asking = true;
        try {
          const res = await discoveryApi.getScanProgress(scanId);
          const p = res.data;
          missing = 0;
          setScanProgress(p);

          if (p.status === 'completed' || p.status === 'failed' || p.status === 'cancelled') {
            // Read before the poll ends: when this fails it is asked again, or what the scan found was never shown.
            const resultsRes = await discoveryApi.getScanResults(scanId);
            if (!progressPollRef.current) return;
            clearInterval(progressPollRef.current);
            progressPollRef.current = null;
            setIsScanning(false);
            queryClient.invalidateQueries({ queryKey: SCAN_HISTORY_KEY });
            setScanResults(resultsRes.data);

            if (p.status === 'completed') {
              toast({
                title: t('DiscoveryPage.toast.scanComplete.title'),
                description: t('DiscoveryPage.toast.scanComplete.description', {
                  count: resultsRes.data.total_discovered,
                }),
              });
            } else if (p.status === 'failed') {
              toast({
                title: t('DiscoveryPage.toast.scanFailed.title'),
                description: (resultsRes.data as { errors?: string[] }).errors?.join('\n'),
                variant: 'destructive',
              });
            }
          }
        } catch (err) {
          // Not there yet, or for a moment. A scan that stays away ended with the server's process: say so.
          missing = isNotFoundError(err) ? missing + 1 : 0;
          if (missing < 5 || !progressPollRef.current) return;
          clearInterval(progressPollRef.current);
          progressPollRef.current = null;
          setIsScanning(false);
          toast({ title: t('DiscoveryPage.toast.scanFailed.title'), description: getApiErrorMessage(err), variant: 'destructive' });
        } finally {
          asking = false;
        }
      }, 1500);
    },
    [queryClient, toast, t],
  );

  useEffect(() => {
    return () => {
      if (progressPollRef.current) clearInterval(progressPollRef.current);
    };
  }, []);

  // ── Mutations ──
  const startScanMutation = useMutation({
    mutationFn: async (request: ScanRequest) => {
      const response = await discoveryApi.startScan(request);
      return response.data;
    },
    onSuccess: (data, request) => {
      setActiveScanId(data.scan_id);
      setScanSiteId(request.site_id || selectedSiteId);
      setIsScanning(true);
      setScanResults(null);
      startProgressPolling(data.scan_id);
      queryClient.invalidateQueries({ queryKey: SCAN_HISTORY_KEY });
      // The server's own sentence (discovery.py, start_scan) is English in every language. Any other is shown as it is.
      const count = Number(/^Scan started for (\d+) targets$/.exec(data.message)?.[1]);
      toast({
        title: t('DiscoveryPage.toast.scanStarted.title'),
        description: count ? t('DiscoveryPage.toast.scanStarted.description', { count }) : data.message,
      });
    },
    onError: (err: any) => {
      toast({
        title: t('DiscoveryPage.toast.scanFailed.title'),
        description: getApiErrorMessage(err, t('DiscoveryPage.toast.scanFailed.description')),
        variant: 'destructive',
      });
    },
  });

  const cancelScanMutation = useMutation({
    mutationFn: async () => {
      if (!activeScanId) return;
      await discoveryApi.cancelScan(activeScanId);
    },
    onSuccess: () => {
      // The poll goes on to the scan's end: it fetches the hosts found so far and reads the history again.
      setIsScanning(false);
      toast({ title: t('DiscoveryPage.toast.scanCancelled.title') });
    },
    onError: (err: any) => {
      toast({
        title: t('DiscoveryPage.toast.cancelFailed.title'),
        description: getApiErrorMessage(err, t('DiscoveryPage.toast.cancelFailed.description')),
        variant: 'destructive',
      });
    },
  });

  const discoverControllerMutation = useMutation({
    mutationFn: async (controllerId: string) => {
      const response = await discoveryApi.discoverController(controllerId, { sync: false });
      return response.data;
    },
    onError: (error: any) => {
      ownRun.current = null;
      setControllerDiscoveryStatus('failed');
      setControllerProgressMsg(getApiErrorMessage(error, t('DiscoveryPage.errors.startDiscovery')));
    },
  });

  const discoverAllMutation = useMutation({
    mutationFn: async (siteId: string | null) => {
      const response = await (siteId ? discoveryApi.discoverSite(siteId) : discoveryApi.discoverAll());
      return response.data;
    },
    onError: (error: any) => {
      ownRun.current = null;
      setControllerDiscoveryStatus('failed');
      setControllerProgressMsg(getApiErrorMessage(error, t('DiscoveryPage.errors.startDiscovery')));
    },
  });

  const agentScanMutation = useMutation({
    mutationFn: async (data: { agentId: string; targets: string[] }) => {
      const response = await discoveryApi.startAgentScan({
        agent_id: data.agentId,
        targets: data.targets,
        // A name the agent does not know (this said 'deep') runs as a quick ping scan there.
        scan_type: 'full',
      });
      return response.data;
    },
    onSuccess: (data) => {
      setAgentTaskId(data.task_id);
      toast({
        title: t('DiscoveryPage.toast.agentScanStarted.title'),
        // It names the agent, and says when an older agent does a quick scan instead.
        description: data.message || t('DiscoveryPage.toast.agentScanStarted.description'),
      });
    },
    onError: (err: any) => {
      toast({
        title: t('DiscoveryPage.toast.agentScanFailed.title'),
        description:
          getApiErrorMessage(err, t('DiscoveryPage.toast.agentScanFailed.description')),
        variant: 'destructive',
      });
    },
  });

  // ── Poll the dispatched agent scan to completion ──
  // The /discovery/agent-scan/{task_id} endpoint returns {status, progress,
  // result, error_message}. Mirror RunScanDialog: poll every 1.5s while the
  // AgentTask is non-terminal, stop on a terminal status. On terminal we clear
  // the in-progress UI, toast success/failure, and invalidate the device list
  // (discovered hosts land in inventory via the agent report path).
  const AGENT_TERMINAL_STATUSES = new Set(['completed', 'failed', 'cancelled']);
  const agentScanQuery = useQuery({
    queryKey: ['discovery', 'agent-scan', agentTaskId],
    queryFn: async () => {
      const res = await discoveryApi.getAgentScanStatus(agentTaskId!);
      return res.data;
    },
    enabled: !!agentTaskId,
    refetchInterval: (query) => {
      const data = query.state.data as { status?: string } | undefined;
      if (data && AGENT_TERMINAL_STATUSES.has(data.status ?? '')) return false;
      return 1500;
    },
  });
  const agentScanTask = agentScanQuery.data;

  // Fire once when the agent scan reaches a terminal state: clear the spinner,
  // surface success/failure, and refresh the inventory lists.
  useEffect(() => {
    if (!agentScanTask || !AGENT_TERMINAL_STATUSES.has(agentScanTask.status)) return;
    if (agentScanTask.status === 'completed') {
      toast({
        title: t('DiscoveryPage.toast.agentScanComplete.title'),
        description: [t('DiscoveryPage.toast.agentScanComplete.description'), agentScanTask.result?.note].filter(Boolean).join('. '),
      });
      queryClient.invalidateQueries({ queryKey: ['devices'] });
      queryClient.invalidateQueries({ queryKey: ['discovered-hosts'] });
    } else {
      toast({
        title: t('DiscoveryPage.toast.agentScanFailed.title'),
        description:
          (agentScanTask as { error_message?: string }).error_message ||
          t('DiscoveryPage.toast.agentScanFailed.description'),
        variant: agentScanTask.status === 'failed' ? 'destructive' : undefined,
      });
    }
    setAgentTaskId(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agentScanTask?.status]);

  const bulkAdoptMutation = useMutation({
    mutationFn: async (devices: DiscoveredDevice[]) => {
      // driver_id is omitted intentionally, backend auto-matches per host
      // and falls back to "generic" for hosts without a confident vendor
      // adapter match (mirrors AgentDiscoveriesTab). Do not invent
      // client-side driver ids like 'generic-snmp' (not a registry id).
      const requests = devices.map((d) => ({
        ip_address: d.ip,
        name: d.hostname || d.ip,
        mac_address: d.mac,
        site_id: adoptSiteId,
        device_type: d.device_type || 'unknown',
      }));
      return adoptHosts(requests);
    },
    onSuccess: (data) => {
      toast({
        title: t('DiscoveryPage.toast.bulkAdoptComplete.title'),
        description: [t('DiscoveryPage.toast.bulkAdoptComplete.description', {
          succeeded: data.succeeded,
          failed: data.failed,
        }), adoptFailures(data.results)].filter(Boolean).join('\n'),
        // Stays as long as the reasons take to read.
        variant: data.failed > 0 ? 'destructive' : undefined,
      });
      setSelectionMode(false);
      setSelectedDevices(new Set());
      queryClient.invalidateQueries({ queryKey: ['discovered-hosts'] });
      forgetDeviceLists(queryClient);
    },
    onError: (err: any) => {
      toast({
        title: t('DiscoveryPage.toast.bulkAdoptFailed.title'),
        description:
          getApiErrorMessage(err, t('DiscoveryPage.toast.bulkAdoptFailed.description')),
        variant: 'destructive',
      });
    },
  });

  // ── Handlers ──
  const handleQuickScan = useCallback(() => {
    const targets = scanTargets
      .split(/[,\n]+/)
      .map((t: string) => t.trim())
      .filter(Boolean);

    if (targets.length === 0) {
      toast({
        title: t('DiscoveryPage.toast.noTargets.title'),
        description: t('DiscoveryPage.toast.noTargets.description'),
        variant: 'destructive',
      });
      return;
    }

    const ports = scanPorts
      .split(',')
      .map((p: string) => parseInt(p.trim(), 10))
      .filter((p: number) => !isNaN(p) && p > 0 && p < 65536);

    startScanMutation.mutate({
      targets,
      tcp_ports: ports.length > 0 ? ports : undefined,
      scan_methods: ['tcp_connect', 'mdns', 'ssdp'],
      // Backend ScanOptionsSchema field names (the FE toggles were dropped
      // before because they used keys the server ignores).
      options: {
        probe_services: probeServices,
        resolve_hostnames: resolveHostnames,
      },
    });
  }, [scanTargets, scanPorts, probeServices, resolveHostnames, startScanMutation, toast, t]);

  const handleWizardScan = useCallback(
    (request: ScanRequest) => {
      // The wizard stays open (showing its pending state) until the scan starts, so a failed
      // start keeps the targets as typed.
      startScanMutation.mutate(request, { onSuccess: () => setWizardOpen(false) });
    },
    [startScanMutation],
  );

  // Controller-type wizard scans don't hit /discovery/scan (no IP targets).
  // They trigger adapter-based discovery on a registered controller and the
  // live status surfaces on the Controllers tab, so route there.
  const handleWizardControllerScan = (controllerId: string) => {
    discoverOne(controllerId);
    setWizardOpen(false);
    // Route to the Controllers tab so live discovery status is visible
    // (setActiveTab is unmemoized; navigate is stable from react-router).
    navigate('/discovery/controllers', { replace: true });
  };

  // The answers come over the socket, one for each controller.
  const awaitAnswers = (asked: ControllerItem[]) => {
    ownRun.current = { waiting: new Map(asked.map((c) => [c.id, c.name])), failed: [] };
    setReadingController(null);
    setControllerStats(null);
    setControllerProgressMsg('');
    setControllerDiscoveryStatus('running');
  };
  const discoverOne = (controllerId: string) => {
    awaitAnswers(allControllers.filter((c) => c.id === controllerId));
    discoverControllerMutation.mutate(controllerId);
  };
  const discoverable = controllers.filter(canDiscover);
  const handleControllerDiscover = () => {
    if (selectedController !== 'all') {
      discoverOne(selectedController);
    } else {
      awaitAnswers(discoverable);
      discoverAllMutation.mutate(selectedSiteId);
    }
  };

  // A controller that is busy with another read is left out, and no event says so.
  useEffect(() => {
    if (controllerDiscoveryStatus !== 'running' || readingController) return;
    const timer = setTimeout(() => {
      const names = [...(ownRun.current?.waiting.values() ?? [])].join(', ');
      ownRun.current = null;
      setControllerDiscoveryStatus('failed');
      setControllerProgressMsg(t('DiscoveryPage.ws.noNews', { names }));
    }, 60_000);
    return () => clearTimeout(timer);
  }, [controllerDiscoveryStatus, readingController, t]);

  const handleFillFromSite = useCallback(
    (siteId: string) => {
      const site = sites.find((s) => s.id === siteId);
      if (site?.subnets?.length) {
        // A one-line field: it drops line breaks.
        setScanTargets(site.subnets.map((s) => s.cidr).join(', '));
      } else if (site) {
        toast({ title: t('DiscoveryPage.toast.noTargets.title'), description: t('DiscoveryPage.networkScan.noSubnets', { site: site.name }) });
      }
    },
    [sites, toast, t],
  );

  // ── Device actions ──
  const handleViewDetails = useCallback((device: DiscoveredDevice) => {
    setSelectedDevice(device);
    setDetailsOpen(true);
  }, []);

  const handleAdoptClick = useCallback((device: DiscoveredDevice) => {
    setAdoptDevice(device);
    setAdoptOpen(true);
  }, []);

  const handleSelectionChange = useCallback((device: DiscoveredDevice, checked: boolean) => {
    setSelectedDevices((prev) => {
      const next = new Set(prev);
      if (checked) next.add(device.ip);
      else next.delete(device.ip);
      return next;
    });
  }, []);

  // ── Computed: convert API devices to component devices, filter ──
  const { data: knownDevices = [] } = useQuery({ ...knownDevicesQuery, enabled: !!scanResults?.devices?.length });
  const componentDevices: DiscoveredDevice[] = (scanResults?.devices || []).map((d) =>
    toComponentDevice(d, isKnownHost({ ip: d.ip_address, mac: d.mac_address }, adoptSiteId, knownDevices)));

  const filteredDevices = componentDevices.filter((d) => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return true;
    return (
      d.ip?.toLowerCase().includes(q) ||
      d.hostname?.toLowerCase().includes(q) ||
      d.vendor?.toLowerCase().includes(q) ||
      textMatches(d.vendor && vendorLabel(d.vendor), q) ||
      d.device_type?.toLowerCase().includes(q) ||
      // As the card shows it: "Access point", not access_point.
      textMatches(d.device_type && typeLabel(d.device_type), q) ||
      textMatches(d.mac, q)
    );
  });

  // Only ticked devices the search leaves showing: hidden ones were adopted unseen.
  const shownSelection = filteredDevices.filter((d) => !d.is_adopted && selectedDevices.has(d.ip));
  const handleBulkAdopt = () => {
    if (shownSelection.length > 0) bulkAdoptMutation.mutate(shownSelection);
  };

  // Reset controller status
  useEffect(() => {
    if (controllerDiscoveryStatus === 'completed' || controllerDiscoveryStatus === 'failed') {
      const timer = setTimeout(() => setControllerDiscoveryStatus('idle'), 5000);
      return () => clearTimeout(timer);
    }
  }, [controllerDiscoveryStatus]);

  const filteredControllers = controllers.filter((c) => {
    const q = controllerSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      (c.name ?? '').toLowerCase().includes(q) ||
      (c.host ?? '').toLowerCase().includes(q) ||
      (c.controller_type ?? '').toLowerCase().includes(q) ||
      textMatches(c.controller_type && typeLabel(c.controller_type), q)
    );
  });

  const hasQueryError = isErrorSites || isErrorControllers || isErrorDrivers;

  // ─────────────────────────────────────────────────────────────────
  // Render
  // ─────────────────────────────────────────────────────────────────

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        icon={Radar}
        title={t('DiscoveryPage.header.title')}
        subtitle={t('DiscoveryPage.header.subtitle')}
        onRefresh={() => refetchControllers()}
        refreshing={controllersLoading}
        actions={
          <div className="flex items-center gap-3">
            <div
              className={cn(
                'w-2 h-2 rounded-full',
                wsStatus === 'online' ? 'bg-success' : 'bg-muted-foreground',
              )}
            />
            <span className="text-sm text-muted-foreground">
              {wsStatus === 'online'
                ? t('DiscoveryPage.status.live')
                : t('DiscoveryPage.status.connecting')}
            </span>
          </div>
        }
      />

      <ViewOnlyNote show={!mayScan && !mayAdopt} />

      {hasQueryError && (
        <InlineErrorBanner onRetry={() => void queryClient.refetchQueries({ type: 'active', predicate: (query) => query.state.status === 'error' })}>
          {t('DiscoveryPage.errors.partialLoad')}
        </InlineErrorBanner>
      )}

      {/* Discovery Stats */}
      <DiscoveryStats />

      {/* Tabs: Network Scan / Controller Discovery / Agent Scan */}
      <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as DiscoveryTab)}>
        <TabsList>
          <TabsTrigger value="network" className="gap-2">
            <Network className="h-4 w-4" />
            {t('DiscoveryPage.tabs.network')}
          </TabsTrigger>
          <TabsTrigger value="controllers" className="gap-2">
            <Server className="h-4 w-4" />
            {t('DiscoveryPage.tabs.controllers')}
          </TabsTrigger>
          <TabsTrigger value="agent" className="gap-2">
            <Bot className="h-4 w-4" />
            {t('DiscoveryPage.tabs.agent')}
          </TabsTrigger>
          <TabsTrigger value="discovered" className="gap-2">
            <Network className="h-4 w-4" />
            {t('DiscoveryPage.tabs.discovered')}
          </TabsTrigger>
          <TabsTrigger value="topology" className="gap-2">
            <Network className="h-4 w-4" />
            {t('DiscoveryPage.tabs.topology')}
          </TabsTrigger>
        </TabsList>

        {/* ═══════════════════════════════════════════════════════════ */}
        {/* NETWORK SCAN TAB */}
        {/* ═══════════════════════════════════════════════════════════ */}
        <TabsContent value="network" className="space-y-6 mt-6">
          {/* Quick scan bar OR Wizard */}
          {wizardOpen ? (
            <ScanWizard
              sites={writableSites}
              controllers={allControllers.filter(canDiscover)}
              onStartScan={handleWizardScan}
              onStartControllerScan={handleWizardControllerScan}
              onCancel={() => {
                setWizardOpen(false);
                requestAnimationFrame(() => wizardButton.current?.focus());
              }}
              isLoading={startScanMutation.isPending || discoverControllerMutation.isPending}
            />
          ) : (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Zap className="h-5 w-5 text-primary" />
                  {t('DiscoveryPage.networkScan.title')}
                </CardTitle>
                <CardDescription>
                  {t('DiscoveryPage.networkScan.description')}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="flex flex-col sm:flex-row gap-3">
                  <div className="flex-1">
                    <Input aria-label={t('DiscoveryPage.networkScan.targetsPlaceholder')}
                      placeholder={t('DiscoveryPage.networkScan.targetsPlaceholder')}
                      value={scanTargets}
                      onChange={(e) => setScanTargets(e.target.value)}
                      disabled={isScanning}
                    />
                  </div>

                  {sites.length > 0 && (
                    <Select onValueChange={handleFillFromSite}>
                      <SelectTrigger aria-label={t('DiscoveryPage.networkScan.fillFromSite')} className="w-auto min-w-[192px] max-w-[280px]">
                        <SelectValue placeholder={t('DiscoveryPage.networkScan.fillFromSite')} />
                      </SelectTrigger>
                      <SelectContent>
                        {sites.map((site) => (
                          <SelectItem key={site.id} value={site.id}>
                            {site.name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  )}

                  {!isScanning ? (
                    <Button
                      onClick={handleQuickScan}
                      className="gap-2"
                      disabled={!mayScan || startScanMutation.isPending}
                    >
                      {startScanMutation.isPending ? (
                        <Loader2 className="h-4 w-4 animate-spin" />
                      ) : (
                        <Play className="h-4 w-4" />
                      )}
                      {t('DiscoveryPage.networkScan.scan')}
                    </Button>
                  ) : (
                    <Button disabled={!mayScan || cancelScanMutation.isPending}
                      variant="destructive"
                      onClick={() => cancelScanMutation.mutate()}
                      className="gap-2"
                    >
                      <Square className="h-4 w-4" />
                      {t('DiscoveryPage.networkScan.cancel')}
                    </Button>
                  )}

                  <Button
                    ref={wizardButton}
                    variant="outline"
                    disabled={!mayScan}
                    onClick={() => setWizardOpen(true)}
                    className="gap-2"
                  >
                    <Settings className="h-4 w-4" />
                    {t('DiscoveryPage.networkScan.wizard')}
                  </Button>
                </div>

                <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
                  <label className="flex items-center gap-2 cursor-pointer">
                    <Checkbox
                      checked={probeServices}
                      onCheckedChange={(v) => setProbeServices(!!v)}
                    />
                    {t('DiscoveryPage.networkScan.probeServices')}
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <Checkbox
                      checked={resolveHostnames}
                      onCheckedChange={(v) => setResolveHostnames(!!v)}
                    />
                    {t('DiscoveryPage.networkScan.resolveHostnames')}
                  </label>
                  <span className="text-muted-foreground">
                    {t('DiscoveryPage.networkScan.ports')}{' '}
                    <code className="text-xs bg-muted px-1 py-0.5 rounded wrap-anywhere">{scanPorts}</code>
                  </span>
                </div>
              </CardContent>
            </Card>
          )}

          {/* Live scan progress */}
          {isScanning && scanProgress && (
            <ScanProgress
              progress={{
                scan_id: activeScanId || '',
                status: scanProgress.status,
                progress: scanProgress.progress_pct ?? 0,
                total_hosts: scanProgress.total_hosts,
                scanned_hosts: scanProgress.scanned_hosts,
                devices_found: scanProgress.devices_found ?? scanProgress.discovered_hosts ?? 0,
                current_activity: scanProgress.current_activity || t('DiscoveryPage.scanProgress.scanning'),
                current_phase: scanProgress.current_phase,
                errors: scanProgress.errors,
              }}
              onCancel={() => cancelScanMutation.mutate()}
              onViewResults={() => {}}
            />
          )}

          {/* Scan Results */}
          {scanResults && (
            <div className="space-y-4">
              {/* Results summary bar */}
              <StatsGrid
                columns={4}
                stats={[
                  { title: t('DiscoveryPage.results.discovered'), value: scanResults.total_discovered ?? 0, icon: Server, variant: 'default' },
                  { title: t('DiscoveryPage.results.manageable'), value: scanResults.total_manageable ?? scanResults.manageable_count ?? 0, icon: CheckCircle, variant: 'success' },
                  { title: t('DiscoveryPage.results.status'), value: statusText(t, scanResults.status), icon: Clock, variant: 'info' },
                  {
                    title: t('DiscoveryPage.results.duration'),
                    value: (() => {
                      const secs = scanResults.elapsed_seconds ?? scanResults.duration_seconds;
                      return secs ? formatUnit(Math.round(secs), 'second') : '-';
                    })(),
                    icon: Zap,
                    variant: 'default',
                  },
                ]}
              />

              {!!scanResults.errors?.length && (
                <div role="status" className="space-y-1 rounded-lg border border-warning/20 bg-warning/10 p-3 text-sm text-warning">
                  {scanResults.errors.map((note) => <p key={note} className="break-words">{note}</p>)}
                </div>
              )}

              {/* Device results with toolbar */}
              <Card>
                <CardHeader className="pb-4">
                  <div className="flex items-center justify-between flex-wrap gap-3">
                    <div className="space-y-1">
                      <CardTitle>
                        {t('DiscoveryPage.results.devicesTitle', { count: filteredDevices.length })}
                      </CardTitle>
                      {!mayAdoptFound ? (
                        <CardDescription>{t(`DiscoveryPage.results.${mayAdopt && !adoptSiteId ? 'adoptNeedsSite' : 'adoptNeeds'}`)}</CardDescription>
                      ) : adoptSiteName && (
                        <CardDescription>{t('DiscoveryPage.results.adoptsTo', { site: adoptSiteName })}</CardDescription>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {/* Search */}
                      <SearchBar
                        value={searchQuery}
                        resultCount={filteredDevices.length}
                        onChange={setSearchQuery}
                        placeholder={t('DiscoveryPage.results.searchPlaceholder')}
                        className="w-full sm:w-56"
                      />

                      {/* Selection mode toggle */}
                      <Button
                        aria-pressed={selectionMode}
                        size="sm"
                        variant={selectionMode ? 'default' : 'outline'}
                        disabled={!mayAdoptFound}
                        onClick={() => {
                          setSelectionMode(!selectionMode);
                          setSelectedDevices(new Set());
                        }}
                        className="gap-1.5"
                      >
                        <CheckSquare className="h-4 w-4" />
                        {t('DiscoveryPage.results.select')}
                      </Button>

                      {/* View mode */}
                      <div className="flex border rounded-md">
                        <Button aria-label={t('common:gridView')} aria-pressed={viewMode === 'grid'}
                          size="icon"
                          variant={viewMode === 'grid' ? 'default' : 'ghost'}
                          className="h-9 w-9 rounded-r-none"
                          onClick={() => setViewMode('grid')}
                        >
                          <Grid3X3 className="h-4 w-4" />
                        </Button>
                        <Button aria-label={t('common:listView')} aria-pressed={viewMode === 'list'}
                          size="icon"
                          variant={viewMode === 'list' ? 'default' : 'ghost'}
                          className="h-9 w-9 rounded-l-none"
                          onClick={() => setViewMode('list')}
                        >
                          <List className="h-4 w-4" />
                        </Button>
                      </div>
                    </div>
                  </div>
                </CardHeader>

                {/* Bulk action bar */}
                {selectionMode && shownSelection.length > 0 && (
                  <div className="mx-6 mb-4 p-3 rounded-lg bg-primary/5 border border-primary/20 flex flex-wrap items-center justify-between gap-2">
                    <span className="text-sm font-medium">
                      {shownSelection.length === 1
                        ? t('DiscoveryPage.results.selectedOne', { count: shownSelection.length })
                        : t('DiscoveryPage.results.selectedOther', { count: shownSelection.length })}
                    </span>
                    <div className="flex gap-2">
                      <Button
                        size="sm"
                        onClick={handleBulkAdopt}
                        disabled={!mayAdoptFound || bulkAdoptMutation.isPending}
                        className="gap-1.5"
                      >
                        {bulkAdoptMutation.isPending ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <CheckCircle className="h-3.5 w-3.5" />
                        )}
                        {t('DiscoveryPage.results.bulkAdopt')}
                      </Button>
                      <Button aria-label={t('common:clearSelection')}
                        size="sm"
                        variant="ghost"
                        onClick={() => {
                          setSelectedDevices(new Set());
                          setSelectionMode(false);
                        }}
                      >
                        <X className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                )}

                <CardContent noOffset>
                  {filteredDevices.length === 0 ? (
                    <EmptyState
                      icon={Search}
                      title={t('DiscoveryPage.results.emptyTitle')}
                      description={t('DiscoveryPage.results.emptyDescription')}
                      variant="compact"
                    />
                  ) : (
                    <div
                      className={cn(
                        'gap-4',
                        viewMode === 'grid'
                          ? 'grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3'
                          : 'flex flex-col',
                      )}
                    >
                      {filteredDevices.map((device, idx) => (
                        <DiscoveredDeviceCard
                          key={`${device.ip}-${idx}`}
                          device={device}
                          siteId={adoptSiteId}
                          onViewDetails={handleViewDetails}
                          onAdopt={adoptSiteId ? handleAdoptClick : undefined}
                          selectionMode={selectionMode}
                          selected={selectedDevices.has(device.ip)}
                          onSelectionChange={handleSelectionChange}
                        />
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          )}

          {/* Empty state */}
          {!isScanning && !scanResults && !wizardOpen && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2">
                <Card className="border-dashed">
                  <CardContent noOffset className="py-12 text-center">
                    <Network className="h-12 w-12 mx-auto text-muted-foreground/50 mb-4" />
                    <h3 className="text-lg font-medium mb-2">{t('DiscoveryPage.ready.title')}</h3>
                    <p className="text-muted-foreground mb-4 max-w-md mx-auto">
                      {t('DiscoveryPage.ready.description')}
                    </p>
                    <div className="flex gap-2 justify-center">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setScanTargets('192.168.1.0/24')}
                      >
                        192.168.1.0/24
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setScanTargets('10.0.0.0/24')}
                      >
                        10.0.0.0/24
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setScanTargets('172.16.0.0/24')}
                      >
                        172.16.0.0/24
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              </div>
              <ScanHistoryPanel />
            </div>
          )}
        </TabsContent>

        {/* ═══════════════════════════════════════════════════════════ */}
        {/* CONTROLLERS TAB */}
        {/* ═══════════════════════════════════════════════════════════ */}
        <TabsContent value="controllers" className="space-y-6 mt-6">
          {/* Controller stats */}
          {controllerStats && (
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <Card>
                <CardContent noOffset>
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-muted-foreground">{t('DiscoveryPage.controllerStats.totalFound')}</p>
                      <p className="text-2xl font-bold">{controllerStats.totalDevices}</p>
                    </div>
                    <Server className="h-8 w-8 text-muted-foreground" />
                  </div>
                </CardContent>
              </Card>
              <Card>
                <CardContent noOffset>
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-muted-foreground">{t('DiscoveryPage.controllerStats.newDevices')}</p>
                      <p className="text-2xl font-bold text-success">
                        {controllerStats.newDevices}
                      </p>
                    </div>
                    <CheckCircle className="h-8 w-8 text-success" />
                  </div>
                </CardContent>
              </Card>
              <Card>
                <CardContent noOffset>
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-muted-foreground">{t('DiscoveryPage.controllerStats.updated')}</p>
                      <p className="text-2xl font-bold text-info">
                        {controllerStats.updatedDevices}
                      </p>
                    </div>
                    <RefreshCw className="h-8 w-8 text-info" />
                  </div>
                </CardContent>
              </Card>
              <Card>
                <CardContent noOffset>
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-muted-foreground">{t('DiscoveryPage.controllerStats.failed')}</p>
                      <p className="text-2xl font-bold text-destructive">
                        {controllerStats.failedControllers}
                      </p>
                    </div>
                    <AlertTriangle className="h-8 w-8 text-destructive" />
                  </div>
                </CardContent>
              </Card>
            </div>
          )}

          {/* Controls */}
          <Card>
            <CardHeader>
              <CardTitle>{t('DiscoveryPage.controllerDiscovery.title')}</CardTitle>
              <CardDescription>
                {t('DiscoveryPage.controllerDiscovery.description')}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap items-center gap-4">
                <div className="w-56">
                  <Select value={selectedController} onValueChange={setSelectedController}>
                    <SelectTrigger aria-label={t('common:filterLabels.controller')}>
                      <SelectValue placeholder={t('DiscoveryPage.controllerDiscovery.allControllers')} />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">{t('DiscoveryPage.controllerDiscovery.allControllers')}</SelectItem>
                      {discoverable.map((c) => (
                        <SelectItem key={c.id} value={c.id}>
                          {c.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <SearchBar
                  value={controllerSearch}
                  resultCount={filteredControllers.length}
                  onChange={setControllerSearch}
                  placeholder={t('DiscoveryPage.controllerDiscovery.searchPlaceholder')}
                />

                <Button
                  onClick={handleControllerDiscover}
                  disabled={!mayScan || controllerDiscoveryStatus === 'running' || discoverable.length === 0}
                  className="gap-2"
                >
                  {controllerDiscoveryStatus === 'running' ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      {t('DiscoveryPage.controllerDiscovery.discovering')}
                    </>
                  ) : (
                    <>
                      <Play className="h-4 w-4" />
                      {t('DiscoveryPage.controllerDiscovery.startDiscovery')}
                    </>
                  )}
                </Button>

                <Button variant="outline" onClick={() => refetchControllers()} className="gap-2">
                  <RefreshCw className="h-4 w-4" />
                  {t('DiscoveryPage.controllerDiscovery.refresh')}
                </Button>
              </div>

              {controllerProgressMsg && (
                <div role="status" className="mt-4 p-4 bg-muted rounded-lg flex items-center gap-3">
                  {controllerDiscoveryStatus === 'running' && (
                    <Loader2 className="h-5 w-5 animate-spin text-primary" />
                  )}
                  {controllerDiscoveryStatus === 'completed' && (
                    <CheckCircle className="h-5 w-5 text-success" />
                  )}
                  {controllerDiscoveryStatus === 'failed' && (
                    <AlertTriangle className="h-5 w-5 text-destructive" />
                  )}
                  <span>{controllerProgressMsg}</span>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Controllers Table */}
          <Card>
            <CardHeader>
              <CardTitle>
                {controllersData
                  ? t('DiscoveryPage.controllersTable.title', { count: filteredControllers.length })
                  : t('DiscoveryPage.tabs.controllers')}
              </CardTitle>
            </CardHeader>
            <CardContent>
              {controllersLoading ? (
                <div className="space-y-2">
                  {Array.from({ length: 5 }).map((_, i) => (
                    <div key={i} className="flex items-center gap-4 px-4 py-3 border-b border-border/30 last:border-0">
                      <Skeleton className="h-4 w-32" />
                      <Skeleton className="h-4 w-20" />
                      <Skeleton className="h-4 w-40" />
                      <Skeleton className="h-5 w-16 rounded-full" />
                      <Skeleton className="h-4 w-24" />
                      <Skeleton className="h-8 w-8 rounded-md ml-auto" />
                    </div>
                  ))}
                </div>
              ) : isErrorControllers && !controllersData ? (
                <ErrorState variant="compact" error={controllersError} onRetry={() => void refetchControllers()} />
              ) : filteredControllers.length === 0 ? (
                <div className="text-center py-8 text-muted-foreground">
                  {t('DiscoveryPage.controllersTable.empty')}
                </div>
              ) : (
                <div className="rounded-md border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('DiscoveryPage.controllersTable.columns.name')}</TableHead>
                        <TableHead>{t('DiscoveryPage.controllersTable.columns.type')}</TableHead>
                        <TableHead>{t('DiscoveryPage.controllersTable.columns.host')}</TableHead>
                        <TableHead>{t('DiscoveryPage.controllersTable.columns.status')}</TableHead>
                        <TableHead>{t('DiscoveryPage.controllersTable.columns.lastSync')}</TableHead>
                        <TableHead className="text-right">{t('DiscoveryPage.controllersTable.columns.actions')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredControllers.map((controller) => (
                        <TableRow key={controller.id}>
                          <TableCell className="font-medium">{controller.name}</TableCell>
                          <TableCell>
                            <TypeBadge type={controller.controller_type} size="sm" />
                          </TableCell>
                          <TableCell className="text-muted-foreground">{controller.host}</TableCell>
                          <TableCell>
                            {/* The API reports connected / disconnected / error /
                                syncing / unreachable / unknown. This cell tested
                                for 'online', so every healthy controller was grey. */}
                            <StatusBadge variant={controllerStatusVariant(controller.status)} size="sm">
                              {t(`controllers:ControllerDetailPage.status.${controller.status}`, {
                                defaultValue: controller.status,
                              })}
                            </StatusBadge>
                          </TableCell>
                          <TableCell className="text-muted-foreground">
                            {controller.last_sync
                              ? formatDateTime(new Date(controller.last_sync))
                              : t('DiscoveryPage.controllersTable.never')}
                          </TableCell>
                          <TableCell className="text-right">
                            <Button aria-label={t('DiscoveryPage.actionOn', { action: t('DiscoveryPage.controllerDiscovery.startDiscovery'), name: controller.name })}
                              size="sm"
                              variant="ghost"
                              onClick={() => discoverOne(controller.id)}
                              disabled={!mayScan || !canDiscover(controller) || controllerDiscoveryStatus === 'running'}
                            >
                              <Radar className="h-4 w-4" />
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Drivers */}
          {drivers.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle>{t('DiscoveryPage.drivers.title', { count: drivers.length })}</CardTitle>
                <CardDescription>
                  {t('DiscoveryPage.drivers.description')}
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
                  {drivers.map((driver) => (
                    <div
                      key={driver.id}
                      className="flex items-center gap-3 p-3 rounded-lg border hover:bg-muted/30"
                    >
                      <div
                        className={cn(
                          'w-10 h-10 rounded-lg flex items-center justify-center',
                          // The vendor's colour from the shared registry, as on every other page.
                          typeTone(driver.vendor),
                        )}
                      >
                        <Server className="h-5 w-5" />
                      </div>
                      <div className="flex-1 min-w-0">
                        <p title={driver.name} className="font-medium text-sm truncate">{driver.name}</p>
                        <p className="text-xs text-muted-foreground">
                          {driver.device_types?.map((type) => deviceTypeText(t, type)).join(', ')}
                        </p>
                      </div>
                      {driver.version && (
                        <Badge variant="outline" className="text-xs shrink-0">
                          v{driver.version}
                        </Badge>
                      )}
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {/* ═══════════════════════════════════════════════════════════ */}
        {/* AGENT SCAN TAB */}
        {/* ═══════════════════════════════════════════════════════════ */}
        <TabsContent value="agent" className="space-y-6 mt-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Bot className="h-5 w-5 text-primary" />
                {t('DiscoveryPage.agentScan.title')}
              </CardTitle>
              <CardDescription>
                {t('DiscoveryPage.agentScan.description')}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {agentsLoading ? (
                <Skeleton className="h-10 w-full" />
              ) : agentsQuery.isError && !agentsData ? (
                <ErrorState variant="compact" error={agentsQuery.error} onRetry={() => void agentsQuery.refetch()} />
              ) : onlineAgents.length === 0 ? (
                <EmptyState
                  icon={Bot}
                  title={t('DiscoveryPage.agentScan.noAgentsTitle')}
                  description={t('DiscoveryPage.agentScan.noAgentsDescription')}
                  variant="compact"
                />
              ) : (
                <>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">
                      {t('DiscoveryPage.agentScan.agentLabel')}
                    </label>
                    <Select
                      value={selectedAgentId}
                      onValueChange={setSelectedAgentId}
                      disabled={agentScanMutation.isPending}
                    >
                      <SelectTrigger aria-label={t('DiscoveryPage.agentScan.agentLabel')} className="sm:w-72">
                        <SelectValue placeholder={t('DiscoveryPage.agentScan.agentPlaceholder')} />
                      </SelectTrigger>
                      <SelectContent>
                        {onlineAgents.map((agent) => (
                          <SelectItem key={agent.id} value={agent.id}>
                            <div className="flex items-center gap-2">
                              <span className="w-1.5 h-1.5 rounded-full bg-success" />
                              {agent.name}
                              {agent.site_name && (
                                <span className="text-xs text-muted-foreground">
                                  · {agent.site_name}
                                </span>
                              )}
                            </div>
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="flex flex-col sm:flex-row gap-3">
                    <div className="flex-1">
                      <Input aria-label={t('DiscoveryPage.agentScan.targetPlaceholder')}
                        placeholder={t('DiscoveryPage.agentScan.targetPlaceholder')}
                        value={agentScanTarget}
                        onChange={(e) => setAgentScanTarget(e.target.value)}
                        disabled={agentScanMutation.isPending}
                      />
                    </div>
                    <Button
                      className="gap-2"
                      disabled={
                        !mayScan ||
                        agentScanMutation.isPending ||
                        !agentScanTarget.trim() ||
                        !selectedAgentId
                      }
                      onClick={() => {
                        const targets = agentScanTarget
                          .split(/[,\n]+/)
                          .map((t) => t.trim())
                          .filter(Boolean);
                        agentScanMutation.mutate({ agentId: selectedAgentId, targets });
                      }}
                    >
                      {agentScanMutation.isPending ? (
                        <Loader2 className="h-4 w-4 animate-spin" />
                      ) : (
                        <Play className="h-4 w-4" />
                      )}
                      {t('DiscoveryPage.agentScan.dispatch')}
                    </Button>
                  </div>
                </>
              )}

              {agentTaskId && (
                <div className="p-4 rounded-lg bg-muted/50 space-y-2">
                  {agentScanQuery.isError && !agentScanTask ? (
                    <FailedRead read={agentScanQuery} />
                  ) : (
                    <div className="flex items-center gap-2 text-sm">
                      <Loader2 className="h-4 w-4 animate-spin text-primary" />
                      <span className="font-medium">{t('DiscoveryPage.agentScan.inProgress')}</span>
                    </div>
                  )}
                  <p className="text-xs text-muted-foreground font-mono">
                    {t('DiscoveryPage.agentScan.taskId', { id: agentTaskId })}
                  </p>
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-4">
                <div className="p-4 rounded-lg border">
                  <div className="flex items-center gap-2 mb-2">
                    <Network className="h-4 w-4 text-blue-500" /* scan option colour */ />
                    <span className="text-sm font-medium">{t('DiscoveryPage.agentScan.l2Probes.title')}</span>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {t('DiscoveryPage.agentScan.l2Probes.description')}
                  </p>
                </div>
                <div className="p-4 rounded-lg border">
                  <div className="flex items-center gap-2 mb-2">
                    <Globe className="h-4 w-4 text-green-500" /* scan option colour */ />
                    <span className="text-sm font-medium">{t('DiscoveryPage.agentScan.protocolDiscovery.title')}</span>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {t('DiscoveryPage.agentScan.protocolDiscovery.description')}
                  </p>
                </div>
                <div className="p-4 rounded-lg border">
                  <div className="flex items-center gap-2 mb-2">
                    <Fingerprint className="h-4 w-4 text-purple-500" /* scan option colour */ />
                    <span className="text-sm font-medium">{t('DiscoveryPage.agentScan.deepFingerprint.title')}</span>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {t('DiscoveryPage.agentScan.deepFingerprint.description')}
                  </p>
                </div>
              </div>
            </CardContent>
          </Card>

          {/* Show scan history here too */}
          <ScanHistoryPanel />
        </TabsContent>

        {/* ═══════════════════════════════════════════════════════════ */}
        {/* DISCOVERED HOSTS TAB, persistent table fed by agents */}
        {/* ═══════════════════════════════════════════════════════════ */}
        <TabsContent value="discovered" className="space-y-6 mt-6">
          <AgentDiscoveriesTab siteId={selectedSiteId || undefined} />
        </TabsContent>

        {/* ═══════════════════════════════════════════════════════════ */}
        {/* TOPOLOGY TAB, React Flow render of subnet + LLDP graph */}
        {/* ═══════════════════════════════════════════════════════════ */}
        <TabsContent value="topology" className="space-y-6 mt-6">
          <TopologyDiscoveryTab siteId={selectedSiteId || undefined} />
        </TabsContent>
      </Tabs>

      {/* ═══════════════════════════════════════════════════════════ */}
      {/* DIALOGS */}
      {/* ═══════════════════════════════════════════════════════════ */}

      {/* Adopt Device Dialog */}
      <AdoptDeviceDialog
        device={adoptDevice}
        open={adoptOpen}
        onOpenChange={setAdoptOpen}
        drivers={drivers}
        siteId={adoptSiteId}
        onAdopted={() => {
          toast({
            title: t('DiscoveryPage.toast.deviceAdopted.title'),
            description: t('DiscoveryPage.toast.deviceAdopted.description', { ip: adoptDevice?.ip }),
          });
          queryClient.invalidateQueries({ queryKey: ['devices'] });
          queryClient.invalidateQueries({ queryKey: ['discovered-hosts'] });
        }}
      />

      {/* Device Details Dialog */}
      <DeviceDetailsDialog
        device={selectedDevice}
        siteId={adoptSiteId}
        open={detailsOpen}
        onOpenChange={setDetailsOpen}
        onAdopt={adoptSiteId ? (d: DiscoveredDevice) => {
          setDetailsOpen(false);
          handleAdoptClick(d);
        } : undefined}
      />
    </div>
  );
}
