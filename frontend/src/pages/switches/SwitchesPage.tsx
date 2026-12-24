/* eslint-disable @typescript-eslint/no-explicit-any */
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState, useMemo, useEffect, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { statusText, statusTone } from '@/lib/statusText';
import { useParams, useNavigate } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import {
  Network,
  Settings,
  RefreshCw,
  MoreVertical,
  Plus,
  Zap,
  Link2,
  ChevronRight,
  ChevronDown,
  Activity,
  Layers,
  Copy,
  Eye,
  AlertTriangle,
  Shield,
  Globe,
  FileText,
  Users,
  History,
  ArrowLeft,
} from 'lucide-react';
import { PageHeader } from '@/components/layout';
import { useMayRead, useMayWrite, usePageSite, ViewOnlyNote } from '@/components/auth/writeAccess';
import { ErrorState } from '@/components/ui/empty-state';
import { Download } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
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
import { Label, RequiredMark } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Progress } from '@/components/ui/progress';
import { Textarea } from '@/components/ui/textarea';
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from '@/components/ui/collapsible';
import { switchesApi, deviceControlApi, configApi } from '@/lib/api';
import type {
  SwitchPort as ApiSwitchPort,
  SwitchClient,
  SwitchPortProfile,
} from '@/lib/api';
import { StatsGrid } from '@/components/ui/stats-grid';
import { EmptyState, InlineErrorBanner } from '@/components/ui/empty-state';
import { useConfirm, useDeviceCapabilities, useToast } from '@/hooks';
import { downloadCsv, escapeCell } from '@/lib/csv';
import { cn } from '@/lib/utils';
import { SwitchClientsTab } from './tabs/SwitchClientsTab';
import { ProfilesTab, PROFILE_TYPES } from './tabs/ProfilesTab';
import {
  MIN_RATE, parseVlanList, portFormFrom, portProblem, portRequests, savePort, switchedOff, vlanFacts, type PortForm,
} from './portForm';
import { PortFacts } from './PortFacts';
import { PortToggle } from './PortToggle';
import { refusedPorts, refusedText, type MatrixPort, type VlanAssignment } from './vlanMatrix';
import { LagsTab } from './tabs/LagsTab';
import { LogsTab } from './tabs/LogsTab';
import { ConfigHistoryTab } from './tabs/ConfigHistoryTab';
import { DiagnosticsTab } from './tabs/DiagnosticsTab';
import { NetworkTab } from './tabs/NetworkTab';
import { AdvancedTab } from './tabs/AdvancedTab';
import { OverviewTab } from './tabs/OverviewTab';
import { PortsTab } from './tabs/PortsTab';
import { VlansTab } from './tabs/VlansTab';
import { ConfigTab } from './tabs/ConfigTab';
import { forgetPorts } from '@/lib/api/deviceLists';
import { getApiErrorMessage } from '@/lib/api/errors';
import { formatSpan } from '@/lib/duration';
import { formatDecimal, formatPercent } from '@/lib/number';
import { vendorLabel } from '@/components/ui/type-badge';
import { localDate } from '@/lib/localInput';
import { readAllPages } from '@/lib/api/readAllPages';

// Types
interface SwitchDevice {
  id: string;
  site_id?: string;
  name: string;
  model: string;
  model_version?: string;
  vendor: string;
  serial_number?: string;
  mac_address?: string;
  ip_address?: string;
  ipv6_address?: string;
  controller_connection_ip?: string;
  site_name: string;
  total_ports: number;
  poe_ports: number;
  sfp_ports: number;
  status: string;
  uptime: number;
  cpu_usage: number;
  memory_usage: number;
  temperature?: number;
  fan_status?: string;
  ports_up: number;
  ports_down: number;
  ports_disabled: number;
  poe_budget: number;
  poe_used: number;
  firmware_version: string;
  hardware_version?: string;
  update_available: boolean;
  vlans_configured: number;
  connected_clients: number;
}

interface Port {
  id: string;
  port_index: number;
  port_name: string;
  port_type: string;
  enabled: boolean;
  link_status: string;
  link_speed?: number;
  /** Null: the server did not read this port's VLANs. */
  vlan_mode: string | null;
  native_vlan: number | null;
  tagged_vlans: number[];
  voice_vlan?: number;
  /** Null: the server sent no PoE part (no PoE, or not known to have it). */
  poe_enabled: boolean | null;
  poe_status?: string;
  poe_power_draw?: number;
  poe_class?: number;
  stp_state?: string;
  neighbor_device?: string;
  neighbor_port?: string;
  sfp_vendor?: string;
  sfp_part_number?: string;
  sfp_type?: string;
  sfp_temperature?: number;
  sfp_tx_power?: number;
  sfp_rx_power?: number;
  sfp_wavelength?: number;
  tx_bytes: number;
  rx_bytes: number;
  tx_packets: number;
  rx_packets: number;
  tx_errors: number;
  rx_errors: number;
  tx_utilization: number;
  rx_utilization: number;
}

interface LAG {
  id: string;
  name: string;
  lag_id: number;
  mode: string;
  member_ports: number[];
  lacp_mode?: string;
  lacp_timeout?: string;
  status: string;
  active_ports: number;
  aggregate_speed: number;
}

// Note: SwitchDevice, Port, PortProfile, LAG interfaces retained for component typing
// API response types are mapped to these internal types

// Helper functions retained for use in summary cards + switch list view
const formatUptime = (seconds?: number) => {
  if (seconds == null) return '-';
  return formatSpan(seconds);
};

const getStatusColor = (status: string) => {
  switch (status) {
    case 'up':
    case 'online':
    case 'forwarding':
    case 'delivering':
      return 'bg-success';
    case 'down':
    case 'searching':
      return 'bg-warning';
    case 'disabled':
    case 'blocking':
      return 'bg-muted-foreground';
    case 'fault':
    case 'offline':
      return 'bg-destructive';
    default:
      return 'bg-muted-foreground';
  }
};


export default function SwitchesPage() {
  // Discovery is where a switch is added; a viewer has no right to it.
  const mayDiscover = useMayRead('discovery:run');
  const { t } = useTranslation('switches');
  const queryClient = useQueryClient();
  const { deviceId: deviceIdFromUrl, tab: tabFromUrl } = useParams<{ deviceId?: string; tab?: string }>();
  const navigate = useNavigate();
  const [openedSwitch, setSelectedSwitch] = useState<SwitchDevice | null>(null);
  usePageSite(openedSwitch?.site_id);
  const [activeTab, setActiveTab] = useState(tabFromUrl || 'overview');
  const [expandedSwitches, setExpandedSwitches] = useState<string[]>([]);
  // Diff range is keyed by version UUIDs (not version_numbers).
  // The backend ``/enterprise/config-versions/{a}/diff/{b}`` endpoint
  // takes UUIDs; tracking numbers here would force a per-click round-
  // trip to resolve them. Display labels still use ``version_number``.
  const [diffVersions, setDiffVersions] = useState<{ a: string; b: string; aLabel: number; bLabel: number } | null>(null);

  const selectSwitch = useCallback((sw: SwitchDevice | null) => {
    setSelectedSwitch(sw);
    if (sw) {
      navigate(`/switches/${sw.id}/${activeTab}`, { replace: true });
    } else {
      navigate('/switches', { replace: true });
      setActiveTab('overview');
    }
  }, [navigate, activeTab]);

  const switchTab = useCallback((tab: string) => {
    setActiveTab(tab);
    if (openedSwitch) {
      navigate(`/switches/${openedSwitch.id}/${tab}`, { replace: true });
    }
  }, [openedSwitch, navigate]);

  // Dialogs
  const [portDialogOpen, setPortDialogOpen] = useState(false);
  const [applyProfileDialogOpen, setApplyProfileDialogOpen] = useState(false);
  // Selected port IDs are owned by PortsTab; copied up here when the user
  // clicks "Apply Profile" so the apply-profile dialog (parent-owned) knows
  // which ports to target.
  const [selectedPortIdsForProfile, setSelectedPortIdsForProfile] = useState<string[]>([]);
  // Which profile the user picked in the apply-profile dialog.
  const [applyProfileId, setApplyProfileId] = useState<string>('');
  const [lagDialogOpen, setLagDialogOpen] = useState(false);
  const [editingLag, setEditingLag] = useState<LAG | null>(null);
  const [lagDeleteConfirm, setLagDeleteConfirm] = useState<LAG | null>(null);
  const [lagForm, setLagForm] = useState({
    name: '',
    mode: 'lacp' as 'lacp' | 'static',
    member_ports: [] as number[],
    lacp_mode: 'active' as 'active' | 'passive',
    lacp_timeout: 'long' as 'long' | 'short',
  });
  const [selectedPort, setSelectedPort] = useState<Port | null>(null);

  // Port profile create/edit dialog
  type ProfileForm = {
    name: string;
    description: string;
    profile_type: string;
    native_vlan: string;
    tagged_vlans: string;
    voice_vlan: string;
    /** Null: the profile leaves it as it is on the port. */
    poe_enabled: boolean | null;
    stp_enabled: boolean | null;
  };
  const emptyProfileForm: ProfileForm = {
    name: '',
    description: '',
    profile_type: 'custom',
    native_vlan: '',
    tagged_vlans: '',
    voice_vlan: '',
    poe_enabled: null,
    stp_enabled: null,
  };
  const [profileDialogOpen, setProfileDialogOpen] = useState(false);
  const [editingProfileId, setEditingProfileId] = useState<string | null>(null);
  const [profileForm, setProfileForm] = useState<ProfileForm>(emptyProfileForm);
  // The edited profile as it was when the dialog opened.
  const [profileWas, setProfileWas] = useState<ProfileForm>(emptyProfileForm);
  const [profileDeleteConfirm, setProfileDeleteConfirm] = useState<SwitchPortProfile | null>(null);

  // Site context
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // Fetch switches from API
  const {
    data: switches,
    isLoading: switchesLoading,
    isError: switchesError,
    error: switchesFailure,
    refetch: _refetchSwitches,
  } = useQuery({
    queryKey: ['switches', { siteId: selectedSiteId }],
    queryFn: () => readAllPages<SwitchDevice>(200, (page) =>
      switchesApi.listSwitches({ ...(selectedSiteId ? { site_id: selectedSiteId } : {}), page, per_page: 200 })),
    staleTime: 30000,
  });

  // The opened switch as the list has it now, so a rename or a status change shows here too.
  const selectedSwitch = (openedSwitch && switches?.find((sw) => sw.id === openedSwitch.id)) || openedSwitch;

  // Resolve /:deviceId from URL once switch list loads
  useEffect(() => {
    if (!switches || !deviceIdFromUrl) return;
    if (selectedSwitch?.id === deviceIdFromUrl) return;
    const match = switches.find((sw: SwitchDevice) => sw.id === deviceIdFromUrl);
    if (match) {
      setSelectedSwitch(match);
    }
  }, [switches, deviceIdFromUrl, selectedSwitch?.id]);

  // Sync active tab from URL
  useEffect(() => {
    if (tabFromUrl && tabFromUrl !== activeTab) {
      setActiveTab(tabFromUrl);
    }
  }, [tabFromUrl, activeTab]);

  // Fetch ports for selected switch
  const {
    data: portsData,
    isLoading: portsLoading,
    isError: portsError,
    error: portsLoadError,
    refetch: refetchPorts,
  } = useQuery({
    queryKey: ['switch-ports', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return [];
      const response = await switchesApi.listPorts(selectedSwitch.id);
      return response.data;
    },
    enabled: !!selectedSwitch,
    staleTime: 15000,
  });

  // Fetch VLANs for selected switch
  const { data: switchVlans, isLoading: switchVlansLoading, error: switchVlansError } = useQuery({
    queryKey: ['switch-vlans', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return [];
      const r = await switchesApi.getVlans(selectedSwitch.id);
      return r.data;
    },
    enabled: !!selectedSwitch,
    staleTime: 30000,
  });

  // Fetch port profiles
  const {
    data: profiles,
    isLoading: profilesLoading,
    error: profilesError,
    refetch: refetchProfiles,
  } = useQuery({
    queryKey: ['port-profiles'],
    queryFn: async () => {
      const response = await switchesApi.listProfiles();
      return response.data;
    },
    staleTime: 60000,
  });

  // Fetch LAGs for selected switch
  const {
    data: lags,
    isLoading: lagsLoading,
    error: lagsError,
    refetch: refetchLags,
  } = useQuery({
    queryKey: ['switch-lags', selectedSwitch?.id],
    queryFn: async (): Promise<LAG[]> => {
      if (!selectedSwitch) return [];
      const response = await switchesApi.listLAGs(selectedSwitch.id);
      return response.data;
    },
    enabled: !!selectedSwitch,
    staleTime: 30000,
  });

  // Network tab queries (lazy-loaded)
  const stpRead = useQuery({
    queryKey: ['switch-stp', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return null;
      const r = await switchesApi.getStpConfig(selectedSwitch.id);
      return r.data;
    },
    enabled: !!selectedSwitch && activeTab === 'config',
    staleTime: 30000,
  });

  const aclRead = useQuery({
    queryKey: ['switch-acl', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return [];
      const r = await switchesApi.getAclRules(selectedSwitch.id);
      return r.data;
    },
    enabled: !!selectedSwitch && activeTab === 'config',
    staleTime: 30000,
  });

  const igmpRead = useQuery({
    queryKey: ['switch-igmp', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return null;
      const r = await switchesApi.getIgmpConfig(selectedSwitch.id);
      return r.data;
    },
    enabled: !!selectedSwitch && activeTab === 'config',
    staleTime: 30000,
  });

  const mirrorRead = useQuery({
    queryKey: ['switch-mirror', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return null;
      const r = await switchesApi.getMirrorConfig(selectedSwitch.id);
      return r.data;
    },
    enabled: !!selectedSwitch && activeTab === 'config',
    staleTime: 30000,
  });

  const qosRead = useQuery({
    queryKey: ['switch-qos', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return null;
      const r = await switchesApi.getQosConfig(selectedSwitch.id);
      return r.data;
    },
    enabled: !!selectedSwitch && activeTab === 'config',
    staleTime: 30000,
  });

  const dhcpSnoopingRead = useQuery({
    queryKey: ['switch-dhcp-snooping', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return null;
      const r = await switchesApi.getDhcpSnoopingConfig(selectedSwitch.id);
      return r.data;
    },
    enabled: !!selectedSwitch && activeTab === 'config',
    staleTime: 30000,
  });

  const routesRead = useQuery({
    queryKey: ['switch-routes', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return [];
      const r = await switchesApi.getStaticRoutes(selectedSwitch.id);
      return r.data;
    },
    enabled: !!selectedSwitch && activeTab === 'network',
    staleTime: 30000,
  });

  const dhcpRead = useQuery({
    queryKey: ['switch-dhcp', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return null;
      const r = await switchesApi.getDhcpConfig(selectedSwitch.id);
      return r.data;
    },
    enabled: !!selectedSwitch && activeTab === 'network',
    staleTime: 30000,
  });

  const lldpRead = useQuery({
    queryKey: ['switch-lldp', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return [];
      const r = await switchesApi.getLldpNeighbors(selectedSwitch.id);
      return r.data;
    },
    enabled: !!selectedSwitch && activeTab === 'network',
    staleTime: 30000,
  });

  const macRead = useQuery({
    queryKey: ['switch-mac-table', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return [];
      const r = await switchesApi.getMacTable(selectedSwitch.id);
      return r.data;
    },
    enabled: !!selectedSwitch && activeTab === 'network',
    staleTime: 30000,
  });

  const eventsRead = useQuery({
    queryKey: ['switch-events', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return [];
      const r = await switchesApi.getEvents(selectedSwitch.id);
      return r.data;
    },
    enabled: !!selectedSwitch && activeTab === 'logs',
    staleTime: 15000,
  });

  const alertsRead = useQuery({
    queryKey: ['switch-alerts', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return [];
      const r = await switchesApi.getAlerts(selectedSwitch.id);
      return r.data;
    },
    enabled: !!selectedSwitch && activeTab === 'logs',
    staleTime: 15000,
  });

  const {
    data: switchClients,
    isLoading: isClientsLoading,
    error: clientsError,
    refetch: refetchClients,
  } = useQuery({
    queryKey: ['switch-clients', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return [];
      const r = await switchesApi.getClients(selectedSwitch.id);
      return r.data;
    },
    enabled: !!selectedSwitch && activeTab === 'clients',
    staleTime: 15000,
  });

  // Config history queries (lazy-loaded)
  const {
    data: configVersions, isLoading: configVersionsLoading, error: configVersionsError, refetch: refetchConfigVersions,
  } = useQuery({
    queryKey: ['config-versions', selectedSwitch?.id],
    queryFn: async () => {
      if (!selectedSwitch) return null;
      const response = await configApi.getVersions(selectedSwitch.id, 100);
      return response.data;
    },
    enabled: !!selectedSwitch && activeTab === 'config-history',
    staleTime: 30000,
  });

  const { data: configDiff, isLoading: diffLoading, error: diffError } = useQuery({
    queryKey: ['config-diff', selectedSwitch?.id, diffVersions?.a, diffVersions?.b],
    queryFn: async () => {
      if (!selectedSwitch || !diffVersions) return null;
      // compareVersions now takes version UUIDs (a, b), the
      // human-readable labels (aLabel/bLabel) stay client-side for
      // the heading.
      const response = await configApi.compareVersions(selectedSwitch.id, diffVersions.a, diffVersions.b);
      return response.data;
    },
    enabled: !!selectedSwitch && !!diffVersions,
  });

  // Capability check for selected switch
  const {
    canPoeControl,
    canPortControl,
    getDisabledReason,
    capabilities,
    error: capabilitiesError,
    refetch: refetchCapabilities,
  } = useDeviceCapabilities(selectedSwitch?.id);

  // Determine which controls should be shown based on capabilities
  const showPoeControls = !selectedSwitch || canPoeControl;
  const showPortControls = !selectedSwitch || canPortControl;
  const poeDisabledReason = selectedSwitch ? getDisabledReason('port.poe_control') : undefined;
  // Not read yet, or the read failed: the controls stay off, but that is not "not supported".
  const portDisabledReason = !selectedSwitch
    ? undefined
    : capabilities
      ? getDisabledReason('port.admin_control')
      : t(capabilitiesError ? 'SwitchesPage.capabilities.notRead' : 'SwitchesPage.capabilities.checking');

  const { toast } = useToast();
  const confirm = useConfirm();
  // The server's own rules: switches.py for the switch, devices.py for its locator LED.
  const mayWrite = useMayWrite('network:write');
  const mayFlashLed = useMayWrite('device:action');

  // LED toggle mutation
  const refreshMutation = useMutation({
    mutationFn: (switchId: string) => switchesApi.refreshSwitch(switchId),
    onSuccess: (resp) => {
      if (selectedSwitch) {
        queryClient.invalidateQueries({ queryKey: ['switches'] });
        queryClient.invalidateQueries({ queryKey: ['switch-ports', selectedSwitch.id] });
        queryClient.invalidateQueries({ queryKey: ['switch-mac-table', selectedSwitch.id] });
      }
      const d = resp.data;
      toast({
        title: t('SwitchesPage.toast.switchRefreshed'),
        description: t('SwitchesPage.toast.switchRefreshedDesc', { clients: t('common:Counted.clients', { count: d.connected_clients }), entries: t('common:Counted.macEntries', { count: d.mac_table_entries }) }),
      });
    },
    onError: (err) => {
      toast({ title: t('SwitchesPage.toast.switchRefreshFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const ledMutation = useMutation({
    mutationFn: ({ deviceId, setting }: { deviceId: string; setting: number }) =>
      deviceControlApi.setLed(deviceId, setting),
    onSuccess: () => {
      toast({ title: t('SwitchesPage.toast.ledUpdated') });
    },
    onError: (err) => {
      toast({ title: t('SwitchesPage.toast.ledUpdateFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  // PoE cycle mutation
  const poeCycleMutation = useMutation({
    mutationFn: ({ switchId, portIndex }: { switchId: string; portIndex: number }) =>
      switchesApi.cyclePoe(switchId, portIndex),
    onSuccess: () => {
      toast({ title: t('SwitchesPage.toast.poeCycleInitiated') });
      forgetPorts(queryClient);
    },
    onError: (err) => {
      toast({ title: t('SwitchesPage.toast.poeCycleFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  // Port bounce mutation (disable → wait → re-enable with recovery)
  const portBounceMutation = useMutation({
    mutationFn: async ({ switchId, portIndex }: { switchId: string; portIndex: number }) => {
      await switchesApi.togglePort(switchId, portIndex, false);
      await new Promise(resolve => setTimeout(resolve, 2000));
      try {
        await switchesApi.togglePort(switchId, portIndex, true);
      } catch (_reEnableError) {
        // Port is disabled · attempt one retry before giving up
        await new Promise(resolve => setTimeout(resolve, 1000));
        await switchesApi.togglePort(switchId, portIndex, true);
      }
    },
    onSuccess: () => {
      toast({ title: t('SwitchesPage.toast.portBounced') });
      forgetPorts(queryClient);
    },
    onError: (err) => {
      toast({ title: t('SwitchesPage.toast.portBounceFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
      forgetPorts(queryClient);
    },
  });

  // Port enable/disable mutation
  const portToggleMutation = useMutation({
    mutationFn: ({ switchId, portIndex, enabled }: { switchId: string; portIndex: number; enabled: boolean }) =>
      switchesApi.togglePort(switchId, portIndex, enabled),
    onSuccess: (_data, variables) => {
      toast({ title: variables.enabled ? t('SwitchesPage.toast.portEnabled') : t('SwitchesPage.toast.portDisabled') });
      forgetPorts(queryClient);
    },
    onError: (err, variables) => {
      toast({
        title: variables.enabled ? t('SwitchesPage.toast.portEnableFailed') : t('SwitchesPage.toast.portDisableFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  // PoE enable/disable mutation
  const poeToggleMutation = useMutation({
    mutationFn: ({ switchId, portIndex, enabled }: { switchId: string; portIndex: number; enabled: boolean }) =>
      switchesApi.togglePoe(switchId, portIndex, enabled),
    onSuccess: (_data, variables) => {
      toast({ title: variables.enabled ? t('SwitchesPage.toast.poeEnabled') : t('SwitchesPage.toast.poeDisabled') });
      forgetPorts(queryClient);
    },
    onError: (err, variables) => {
      toast({
        title: variables.enabled ? t('SwitchesPage.toast.poeEnableFailed') : t('SwitchesPage.toast.poeDisableFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  // LAG mutations
  const lagCreateMutation = useMutation({
    mutationFn: (data: typeof lagForm) =>
      switchesApi.createLAG(selectedSwitch!.id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['switch-lags', selectedSwitch?.id] });
      setLagDialogOpen(false);
      setLagForm({ name: '', mode: 'lacp', member_ports: [], lacp_mode: 'active', lacp_timeout: 'long' });
      toast({ title: t('SwitchesPage.toast.lagCreated') });
    },
    onError: (err: any) => toast({ title: getApiErrorMessage(err, t('SwitchesPage.toast.lagCreateFailed')), variant: 'destructive' }),
  });

  const lagUpdateMutation = useMutation({
    mutationFn: ({ lagId, data }: { lagId: number; data: Partial<typeof lagForm> }) =>
      switchesApi.updateLAG(selectedSwitch!.id, lagId, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['switch-lags', selectedSwitch?.id] });
      setEditingLag(null);
      toast({ title: t('SwitchesPage.toast.lagUpdated') });
    },
    onError: (err: any) => toast({ title: getApiErrorMessage(err, t('SwitchesPage.toast.lagUpdateFailed')), variant: 'destructive' }),
  });

  // Only what differs from the group as served: the server merges, and a field sent back would overwrite the switch.
  const lagChanges: Partial<typeof lagForm> = {};
  if (editingLag) {
    if (lagForm.name !== editingLag.name) lagChanges.name = lagForm.name;
    if (lagForm.mode !== editingLag.mode) lagChanges.mode = lagForm.mode;
    if ([...lagForm.member_ports].sort().join() !== [...editingLag.member_ports].sort().join()) lagChanges.member_ports = lagForm.member_ports;
    if (lagForm.mode === 'lacp' && lagForm.lacp_mode !== editingLag.lacp_mode) lagChanges.lacp_mode = lagForm.lacp_mode;
  }

  const lagDeleteMutation = useMutation({
    mutationFn: (lagId: number) => switchesApi.deleteLAG(selectedSwitch!.id, lagId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['switch-lags', selectedSwitch?.id] });
      setLagDeleteConfirm(null);
      toast({ title: t('SwitchesPage.toast.lagDeleted') });
    },
    onError: (err: any) => toast({ title: getApiErrorMessage(err, t('SwitchesPage.toast.lagDeleteFailed')), variant: 'destructive' }),
  });

  // Port profile create/edit/duplicate/delete (DB-backed /switches/profiles).
  const profileFormToPayload = (form: ProfileForm): Partial<SwitchPortProfile> => {
    const tagged = parseVlanList(form.tagged_vlans).vlans;
    return {
      name: form.name.trim(),
      // null clears it; a left-out field keeps its old value.
      description: form.description.trim() || null,
      profile_type: form.profile_type,
      native_vlan: form.native_vlan ? Number(form.native_vlan) : null,
      tagged_vlans: tagged.length ? tagged : null,
      voice_vlan: form.voice_vlan ? Number(form.voice_vlan) : null,
      poe_enabled: form.poe_enabled,
      stp_enabled: form.stp_enabled,
    };
  };

  const profileCreateMutation = useMutation({
    // The site only when it is created: sent with an edit it would move the profile to the selected site.
    mutationFn: (form: ProfileForm) =>
      switchesApi.createProfile({ ...profileFormToPayload(form), ...(selectedSiteId ? { site_id: selectedSiteId } : {}) }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['port-profiles'] });
      setProfileDialogOpen(false);
      setProfileForm(emptyProfileForm);
      toast({ title: t('ProfilesTab.toast.created') });
    },
    onError: (err: any) =>
      toast({ title: getApiErrorMessage(err, t('common:error', { ns: 'common' })), variant: 'destructive' }),
  });

  const profileUpdateMutation = useMutation({
    mutationFn: ({ id, changes }: { id: string; changes: Partial<SwitchPortProfile> }) =>
      switchesApi.updateProfile(id, changes),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['port-profiles'] });
      setProfileDialogOpen(false);
      setEditingProfileId(null);
      setProfileForm(emptyProfileForm);
      toast({ title: t('ProfilesTab.toast.saved') });
    },
    onError: (err: any) =>
      toast({ title: getApiErrorMessage(err, t('common:error', { ns: 'common' })), variant: 'destructive' }),
  });

  const profileDeleteMutation = useMutation({
    mutationFn: (id: string) => switchesApi.deleteProfile(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['port-profiles'] });
      setProfileDeleteConfirm(null);
      toast({ title: t('ProfilesTab.toast.deleted') });
    },
    onError: (err: any) =>
      toast({ title: getApiErrorMessage(err, t('common:error', { ns: 'common' })), variant: 'destructive' }),
  });

  // A server that reports whether a write failed half way is one that writes a profile to the switch; an older one
  // changes FreeSDN's own record only. Its answer does not say which.
  const profilesReachSwitch = !!portsData?.some((p) => p.uncertain !== undefined);

  // Apply a DB-backed profile to the ports the user selected in PortsTab.
  const applyProfileMutation = useMutation({
    mutationFn: ({ profileId, portIds, confirmed }: { profileId: string; portIds: string[]; confirmed: boolean }) =>
      switchesApi.applyProfile(selectedSwitch!.id, {
        profile_id: profileId, port_ids: portIds, ...(confirmed ? { confirm_switch_off: true } : {}),
      }),
    onSuccess: (res: any, { portIds }) => {
      setApplyProfileDialogOpen(false);
      setApplyProfileId('');
      setSelectedPortIdsForProfile([]);
      const count: number = res?.data?.ports_updated ?? portIds.length;
      if (!profilesReachSwitch) {
        toast({
          title: t('SwitchesPage.toast.profileApplied', { count }),
          description: t('SwitchesPage.toast.profileNotOnSwitch'),
        });
        return;
      }
      const left = portIds.length - count;
      toast({
        title: t('SwitchesPage.toast.profileWritten', { count }),
        ...(left > 0 ? { description: t('SwitchesPage.toast.profileLeftOut', { count: left }) } : {}),
      });
    },
    onError: (err: any) => toast({
      title: t('SwitchesPage.toast.profileApplyFailed'),
      description: getApiErrorMessage(err, t('common:error', { ns: 'common' })),
      variant: 'destructive',
    }),
    // Also after a failure: some of the ports can have the profile.
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ['switch-ports', selectedSwitch?.id] });
      queryClient.invalidateQueries({ queryKey: ['port-profiles'] });
    },
  });

  /** Asks before settings go off on a port, and says what that means for a device powered by it. */
  const askSwitchOff = (title: string, items: string[], poe: boolean) => confirm({
    title,
    items,
    description: poe ? t('SwitchesPage.portDialog.offPoe') : undefined,
    confirmLabel: t('SwitchesPage.portDialog.offConfirm'),
    destructive: true,
  });

  const handleApplyProfile = async () => {
    const profile = profiles?.find((p) => p.id === applyProfileId);
    const portIds = selectedPortIdsForProfile;
    if (!profile || portIds.length === 0) return;
    const poeOff = profile.poe_enabled === false && !!portsData?.some((p) => p.poe_config && portIds.includes(p.id));
    const off = [...(poeOff ? ['PoE'] : []), ...(profile.stp_enabled === false ? ['STP'] : [])];
    const confirmed = profilesReachSwitch && off.length > 0;
    if (confirmed && !(await askSwitchOff(
      t('SwitchesPage.applyProfile.offTitle', { count: portIds.length, name: profile.name }), off, poeOff,
    ))) return;
    applyProfileMutation.mutate({ profileId: profile.id, portIds, confirmed });
  };

  const openCreateProfile = () => {
    setEditingProfileId(null);
    setProfileForm(emptyProfileForm);
    setProfileDialogOpen(true);
  };

  const profileToForm = (p: SwitchPortProfile): ProfileForm => ({
    name: p.name,
    description: p.description || '',
    profile_type: p.profile_type || 'custom',
    native_vlan: p.native_vlan != null ? String(p.native_vlan) : '',
    tagged_vlans: (p.tagged_vlans || []).join(', '),
    voice_vlan: p.voice_vlan != null ? String(p.voice_vlan) : '',
    poe_enabled: p.poe_enabled ?? null,
    stp_enabled: p.stp_enabled ?? null,
  });

  const openEditProfile = (p: SwitchPortProfile) => {
    setEditingProfileId(p.id);
    setProfileForm(profileToForm(p));
    setProfileWas(profileToForm(p));
    setProfileDialogOpen(true);
  };

  const openDuplicateProfile = (p: SwitchPortProfile) => {
    setEditingProfileId(null);
    setProfileForm({ ...profileToForm(p), name: t('SwitchesPage.actions.copyName', { name: p.name }) });
    setProfileDialogOpen(true);
  };

  const badProfileVlan = parseVlanList(profileForm.tagged_vlans).bad;

  // Only what the user changed: an empty tagged list sent back would become "no setting", or the other way round.
  const profileChanges: Partial<SwitchPortProfile> = {};
  if (editingProfileId) {
    const was = profileFormToPayload(profileWas);
    const now = profileFormToPayload(profileForm);
    for (const key of Object.keys(now) as (keyof SwitchPortProfile)[]) {
      if (JSON.stringify(now[key]) !== JSON.stringify(was[key])) Object.assign(profileChanges, { [key]: now[key] });
    }
  }
  const profileUnchanged = !!editingProfileId && Object.keys(profileChanges).length === 0;

  const submitProfile = () => {
    if (!profileForm.name.trim() || badProfileVlan !== undefined || profileUnchanged) return;
    if (editingProfileId) {
      profileUpdateMutation.mutate({ id: editingProfileId, changes: profileChanges });
    } else {
      profileCreateMutation.mutate(profileForm);
    }
  };

  // VLAN port assignment mutation
  const vlanAssignMutation = useMutation({
    mutationFn: (assignments: VlanAssignment[]) =>
      switchesApi.bulkVlanAssignment(selectedSwitch!.id, { assignments }),
    onSuccess: ({ data }) => {
      queryClient.invalidateQueries({ queryKey: ['switch-vlans', selectedSwitch?.id] });
      queryClient.invalidateQueries({ queryKey: ['switch-ports', selectedSwitch?.id] });
      const refused = refusedPorts(data);
      if (refused.length === 0) {
        toast({ title: t('SwitchesPage.toast.vlanAssignmentsUpdated') });
        return;
      }
      toast({
        title: t('SwitchesPage.toast.vlanAssignmentsPartlyFailed', { count: refused.reduce((n, r) => n + r.ports.length, 0) }),
        description: refusedText(t, data),
        variant: 'destructive',
      });
    },
    onError: (err: any) => toast({ title: getApiErrorMessage(err, t('SwitchesPage.toast.vlanAssignmentsFailed')), variant: 'destructive' }),
  });

  // The port dialog: the form, and what the server reported when it opened. Only the difference is sent.
  const [portEdit, setPortEdit] = useState<{ form: PortForm; was: PortForm } | null>(null);
  const [portSaving, setPortSaving] = useState(false);
  const setPort = (change: Partial<PortForm>) =>
    setPortEdit((edit) => edit && { ...edit, form: { ...edit.form, ...change } });

  // Map API ports to internal Port type
  const ports: (Port & MatrixPort)[] = useMemo(() => {
    if (!portsData) return [];
    return portsData.map((p: ApiSwitchPort) => ({
      id: p.id,
      port_index: p.port_index,
      port_name: p.name,
      port_type: p.port_type,
      enabled: p.enabled,
      link_status: p.status?.link_status || 'down',
      link_speed: p.status?.link_speed,
      vlan_mode: p.vlan_config?.mode ?? null,
      native_vlan: p.vlan_config?.native_vlan ?? null,
      tagged_vlans: p.vlan_config?.tagged_vlans || [],
      ...vlanFacts(p),
      poe_enabled: p.poe_config?.enabled ?? null,
      poe_status: p.status?.poe_status,
      poe_power_draw: p.status?.poe_power_draw,
      poe_class: p.status?.poe_class,
      stp_state: p.status?.stp_state,
      neighbor_device: p.status?.neighbor_device,
      neighbor_port: p.status?.neighbor_port,
      sfp_vendor: (p.status as any)?.sfp_vendor,
      sfp_part_number: (p.status as any)?.sfp_part_number,
      sfp_type: (p.status as any)?.sfp_type,
      sfp_temperature: (p.status as any)?.sfp_temperature,
      sfp_tx_power: (p.status as any)?.sfp_tx_power,
      sfp_rx_power: (p.status as any)?.sfp_rx_power,
      sfp_wavelength: (p.status as any)?.sfp_wavelength,
      tx_bytes: p.status?.tx_bytes || 0,
      rx_bytes: p.status?.rx_bytes || 0,
      tx_packets: p.status?.tx_packets || 0,
      rx_packets: p.status?.rx_packets || 0,
      tx_errors: p.status?.tx_errors || 0,
      rx_errors: p.status?.rx_errors || 0,
      tx_utilization: p.status?.tx_utilization || 0,
      rx_utilization: p.status?.rx_utilization || 0,
    }));
  }, [portsData]);

  // Client-side CSV export of the currently-loaded switch list.
  const handleExportSwitches = () => {
    if (!switches || switches.length === 0) {
      toast({ title: t('SwitchesPage.empty.title'), variant: 'destructive' });
      return;
    }
    const columns: Array<keyof SwitchDevice> = [
      'name', 'vendor', 'model', 'serial_number', 'ip_address', 'mac_address',
      'site_name', 'status', 'total_ports', 'ports_up', 'ports_down',
      'poe_used', 'poe_budget', 'firmware_version', 'connected_clients',
    ];
    // Route through the shared guarded escaper: it adds the spreadsheet
    // formula-injection neutralisation this local copy
    // lacked, and also quotes on a bare CR.
    const escape = (v: unknown) => escapeCell(v);
    const header = columns.join(',');
    const rows = switches.map((sw) => columns.map((c) => escape((sw as SwitchDevice)[c])).join(','));
    const csv = [header, ...rows].join('\n');
    downloadCsv(`switches-${localDate()}.csv`, csv);
  };

  const toggleSwitchExpand = (switchId: string) => {
    setExpandedSwitches(prev =>
      prev.includes(switchId)
        ? prev.filter(id => id !== switchId)
        : [...prev, switchId]
    );
  };

  const handlePortEdit = (port: Port) => {
    const served = portsData?.find((p) => p.id === port.id);
    if (!served) return;
    const form = portFormFrom(served);
    setSelectedPort(port);
    setPortEdit({ form, was: form });
    setPortDialogOpen(true);
  };

  const portForm = portEdit?.form;
  const portIssue = portEdit && portProblem(portEdit.form, portEdit.was);
  const portCanSave = !!portEdit && !portIssue && !portSaving && portRequests(portEdit.form, portEdit.was).length > 0;
  const badTaggedVlan = portForm && portForm.vlan_mode !== 'access' ? parseVlanList(portForm.tagged_vlans).bad : undefined;

  // What is only shown: the dialog cannot change it.
  const servedPort = portsData?.find((p) => p.id === selectedPort?.id);

  const handlePortSave = async () => {
    if (!selectedSwitch || !selectedPort || !portEdit || !portCanSave) return;
    const off = switchedOff(portEdit.form, portEdit.was);
    if (off.length > 0 && !(await askSwitchOff(
      t('SwitchesPage.portDialog.offTitle', { name: selectedPort.port_name }),
      off.map((l) => t(`SwitchesPage.portDialog.${l}`)), off.includes('tabs.poe'),
    ))) return;
    setPortSaving(true);
    const result = await savePort(
      selectedSwitch.id, selectedPort.port_index, portEdit.form, portEdit.was, t('SwitchesPage.portDialog.refused'),
    );
    setPortSaving(false);
    queryClient.invalidateQueries({ queryKey: ['switch-ports', selectedSwitch.id] });
    if (result.failed.length === 0) {
      toast({ title: t('SwitchesPage.toast.portConfigSaved') });
      setPortDialogOpen(false);
      return;
    }
    // The dialog stays open with what was not saved, so Save sends only that again.
    setPortEdit({ form: portEdit.form, was: result.was });
    toast({
      title: t(result.saved ? 'SwitchesPage.toast.portConfigPartlySaved' : 'SwitchesPage.toast.portConfigSaveFailed'),
      description: result.failed
        .map((f) => `${f.labels.map((l) => t(`SwitchesPage.portDialog.${l}`)).join(', ')}: ${f.reason}`)
        .join('; '),
      variant: 'destructive',
    });
  };

  // Switch detail view
  if (selectedSwitch) {
    return (
      <div className="space-y-6">
          {/* Header */}
          <PageHeader
            icon={Network}
            title={selectedSwitch.name}
            description={`${vendorLabel(selectedSwitch.vendor)} ${selectedSwitch.model} • ${selectedSwitch.site_name}`}
            breadcrumbs={
              <button
                type="button"
                onClick={() => selectSwitch(null)}
                className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                {t('SwitchesPage.actions.back')}
              </button>
            }
            actions={
              <>
                <Badge variant={{ success: 'default', destructive: 'destructive', warning: 'outline', muted: 'secondary' }[statusTone(selectedSwitch.status)] as 'default' | 'destructive' | 'outline' | 'secondary'}>
                  {statusText(t, selectedSwitch.status)}
                </Badge>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={!mayWrite || refreshMutation.isPending}
                  onClick={() => refreshMutation.mutate(selectedSwitch.id)}
                >
                  <RefreshCw className={`mr-2 h-4 w-4 ${refreshMutation.isPending ? 'animate-spin' : ''}`} />
                  {refreshMutation.isPending ? t('SwitchesPage.actions.refreshing') : t('SwitchesPage.actions.refresh')}
                </Button>
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button aria-label={t('common:moreActions')} variant="outline" size="sm">
                      <MoreVertical className="h-4 w-4" />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end">
                    <DropdownMenuItem onClick={() => switchTab('config')}>
                      <Settings className="mr-2 h-4 w-4" />
                      {t('SwitchesPage.menu.configureStp')}
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => switchTab('network')}>
                      <Eye className="mr-2 h-4 w-4" />
                      {t('SwitchesPage.menu.viewMacTable')}
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => switchTab('config')}>
                      <Activity className="mr-2 h-4 w-4" />
                      {t('SwitchesPage.menu.portMirroring')}
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              </>
            }
          />

        <ViewOnlyNote show={!mayWrite && !mayFlashLed} />

        {/* Capability Warning Banner */}
        {!capabilities && capabilitiesError && (
          <InlineErrorBanner onRetry={() => { void refetchCapabilities(); }}>
            {t('SwitchesPage.capabilities.notRead')} {getApiErrorMessage(capabilitiesError)}
          </InlineErrorBanner>
        )}
        {capabilities && (!showPortControls || !showPoeControls) && (
          <div className="rounded-lg border border-warning/30 bg-warning/10 p-4">
            <div className="flex items-start gap-3">
              <AlertTriangle className="h-5 w-5 text-warning mt-0.5" />
              <div>
                <h2 className="font-medium text-warning">
                  {t('SwitchesPage.capabilities.limitedTitle')}
                </h2>
                <p className="text-sm text-foreground/80 mt-1">
                  {!showPortControls && (
                    <span className="block">
                      <strong>{t('SwitchesPage.capabilities.portControlLabel')}</strong> {portDisabledReason || t('SwitchesPage.capabilities.portNotSupported')}
                    </span>
                  )}
                  {!showPoeControls && (
                    <span className="block">
                      <strong>{t('SwitchesPage.capabilities.poeControlLabel')}</strong> {poeDisabledReason || t('SwitchesPage.capabilities.poeNotSupported')}
                    </span>
                  )}
                </p>
              </div>
            </div>
          </div>
        )}

        {/* Summary Cards */}
        <div className="grid gap-4 md:grid-cols-5">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">{t('SwitchesPage.summary.ports')}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex items-center gap-2">
                <span className="text-2xl font-bold text-success">{selectedSwitch.ports_up}</span>
                <span className="text-muted-foreground">/ {selectedSwitch.total_ports}</span>
              </div>
              <p className="text-xs text-muted-foreground mt-1">
                {t('SwitchesPage.summary.portsDownDisabled', { down: selectedSwitch.ports_down, disabled: selectedSwitch.ports_disabled })}
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">{t('SwitchesPage.summary.poePower')}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{formatDecimal(selectedSwitch.poe_used, 1)}W</div>
              <Progress
                value={selectedSwitch.poe_budget > 0 ? (selectedSwitch.poe_used / selectedSwitch.poe_budget) * 100 : 0}
                className="mt-1 h-2"
              />
              <p className="text-xs text-muted-foreground mt-1">
                {t('SwitchesPage.summary.ofBudget', { budget: selectedSwitch.poe_budget })}
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">{t('SwitchesPage.summary.cpu')}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{formatPercent(selectedSwitch.cpu_usage)}</div>
              <Progress value={selectedSwitch.cpu_usage} className="mt-1 h-2" />
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">{t('SwitchesPage.summary.memory')}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{formatPercent(selectedSwitch.memory_usage)}</div>
              <Progress value={selectedSwitch.memory_usage} className="mt-1 h-2" />
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">{t('SwitchesPage.summary.uptime')}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{formatUptime(selectedSwitch.uptime)}</div>
              <p className="text-xs text-muted-foreground mt-1">
                {selectedSwitch.firmware_version}
              </p>
            </CardContent>
          </Card>
        </div>

        {/* Tabs */}
        <Tabs value={activeTab} onValueChange={switchTab}>
          <TabsList>
            <TabsTrigger value="overview">
              <Eye className="mr-2 h-4 w-4" />
              {t('SwitchesPage.tabs.overview')}
            </TabsTrigger>
            <TabsTrigger value="ports">
              <Network className="mr-2 h-4 w-4" />
              {t('SwitchesPage.tabs.ports')}
            </TabsTrigger>
            <TabsTrigger value="vlans">
              <Layers className="mr-2 h-4 w-4" />
              {t('SwitchesPage.tabs.vlans')}
            </TabsTrigger>
            <TabsTrigger value="lags">
              <Link2 className="mr-2 h-4 w-4" />
              {t('SwitchesPage.tabs.lags')}
            </TabsTrigger>
            <TabsTrigger value="profiles">
              <Copy className="mr-2 h-4 w-4" />
              {t('SwitchesPage.tabs.profiles')}
            </TabsTrigger>
            <TabsTrigger value="network">
              <Globe className="mr-2 h-4 w-4" />
              {t('SwitchesPage.tabs.network')}
            </TabsTrigger>
            <TabsTrigger value="config">
              <Shield className="mr-2 h-4 w-4" />
              {t('SwitchesPage.tabs.config')}
            </TabsTrigger>
            <TabsTrigger value="config-history">
              <History className="mr-2 h-4 w-4" />
              {t('SwitchesPage.tabs.configHistory')}
            </TabsTrigger>
            <TabsTrigger value="logs">
              <FileText className="mr-2 h-4 w-4" />
              {t('SwitchesPage.tabs.logs')}
            </TabsTrigger>
            <TabsTrigger value="clients">
              <Users className="mr-2 h-4 w-4" />
              {t('SwitchesPage.tabs.clients')}
            </TabsTrigger>
            <TabsTrigger value="diagnostics">
              <Activity className="mr-2 h-4 w-4" />
              {t('SwitchesPage.tabs.diagnostics')}
            </TabsTrigger>
            <TabsTrigger value="advanced">
              <Settings className="mr-2 h-4 w-4" />
              {t('SwitchesPage.tabs.advanced')}
            </TabsTrigger>
          </TabsList>

          {/* ═══ Overview Tab ═══ */}
          <TabsContent value="overview" className="space-y-4">
            <OverviewTab
              selectedSwitch={selectedSwitch}
              ports={ports}
              ledPending={ledMutation.isPending}
              onFlashLed={() => ledMutation.mutate({ deviceId: selectedSwitch.id, setting: 1 })}
            />
          </TabsContent>

          {/* ═══ Ports Tab ═══ */}
          <TabsContent value="ports" className="space-y-4">
            {/* The table shows its own skeleton, and the server's reason
                with a retry when the ports fail to load. */}
            <PortsTab
              ports={ports}
              selectedSwitchId={selectedSwitch?.id}
              showPortControls={showPortControls}
              showPoeControls={showPoeControls}
              portDisabledReason={portDisabledReason}
              portBounceMutation={portBounceMutation}
              poeCycleMutation={poeCycleMutation}
              portToggleMutation={portToggleMutation}
              poeToggleMutation={poeToggleMutation}
              onPortEdit={handlePortEdit}
              onApplyProfile={(selected) => {
                setSelectedPortIdsForProfile(selected);
                setApplyProfileDialogOpen(true);
              }}
              isLoading={portsLoading}
              error={portsLoadError}
              onRetry={() => { void refetchPorts(); }}
            />
          </TabsContent>

          {/* ═══ VLANs Tab ═══ */}
          <TabsContent value="vlans" className="space-y-4">
            {portsError || switchVlansError ? (
              <ErrorState
                error={portsLoadError ?? switchVlansError}
                message={t('SwitchesPage.errorState.message')}
                onRetry={() => {
                  queryClient.invalidateQueries({ queryKey: ['switch-vlans', selectedSwitch?.id] });
                  queryClient.invalidateQueries({ queryKey: ['switch-ports', selectedSwitch?.id] });
                }}
              />
            ) : portsLoading || switchVlansLoading ? (
              <div className="flex items-center justify-center py-12">
                <RefreshCw className="h-6 w-6 animate-spin text-muted-foreground" />
              </div>
            ) : (
              <VlansTab
                ports={ports}
                switchVlans={switchVlans}
                vlanAssignPending={vlanAssignMutation.isPending}
                onApply={(assignments) => vlanAssignMutation.mutateAsync(assignments).then(
                  ({ data }) => refusedPorts(data).flatMap((r) => r.ports),
                  () => assignments.map((a) => a.port_index),
                )}
              />
            )}
          </TabsContent>

          {/* ═══ LAGs Tab ═══ */}
          <TabsContent value="lags" className="space-y-4">
            {lagsError ? <ErrorState error={lagsError} onRetry={() => { void refetchLags(); }} /> : <LagsTab
              lags={lags}
              lagsLoading={lagsLoading}
              onCreate={() => {
                setLagForm({ name: '', mode: 'lacp', member_ports: [], lacp_mode: 'active', lacp_timeout: 'long' });
                setLagDialogOpen(true);
              }}
              onEdit={(lag) => {
                setEditingLag(lag);
                setLagForm({
                  name: lag.name,
                  mode: lag.mode as 'lacp' | 'static',
                  member_ports: lag.member_ports,
                  lacp_mode: (lag.lacp_mode ?? 'active') as 'active' | 'passive',
                  lacp_timeout: (lag.lacp_timeout ?? 'long') as 'long' | 'short',
                });
              }}
              onDelete={(lag) => setLagDeleteConfirm(lag)}
            />}
          </TabsContent>

          {/* ═══ Profiles Tab ═══ */}
          <TabsContent value="profiles" className="space-y-4">
            {profilesError ? <ErrorState error={profilesError} onRetry={() => { void refetchProfiles(); }} /> : <ProfilesTab
              profiles={profiles}
              profilesLoading={profilesLoading}
              reachSwitch={profilesReachSwitch}
              onCreate={openCreateProfile}
              onEdit={openEditProfile}
              onDuplicate={openDuplicateProfile}
              onDelete={setProfileDeleteConfirm}
            />}
          </TabsContent>

          {/* ═══ Network Tab ═══ */}
          <TabsContent value="network" className="space-y-4">
            <NetworkTab lldp={lldpRead} routes={routesRead} dhcp={dhcpRead} mac={macRead} />
          </TabsContent>

          {/* ═══ Config Tab ═══ */}
          <TabsContent value="config" className="space-y-4">
            <ConfigTab stp={stpRead} acl={aclRead} igmp={igmpRead} mirror={mirrorRead} qos={qosRead} dhcpSnooping={dhcpSnoopingRead} />
          </TabsContent>

          {/* ═══ Config History Tab ═══ */}
          <TabsContent value="config-history" className="space-y-4">
            {configVersionsError ? <ErrorState error={configVersionsError} onRetry={() => { void refetchConfigVersions(); }} /> : <ConfigHistoryTab
              configVersions={configVersions}
              configVersionsLoading={configVersionsLoading}
              configDiff={configDiff}
              diffLoading={diffLoading}
              diffError={diffError}
              diffVersions={diffVersions}
              onSelectDiff={setDiffVersions}
            />}
          </TabsContent>

          {/* ═══ Logs Tab ═══ */}
          <TabsContent value="logs" className="space-y-4">
            <LogsTab alerts={alertsRead} events={eventsRead} />
          </TabsContent>

          {/* ═══ Clients Tab ═══ */}
          <TabsContent value="clients" className="space-y-4">
            <SwitchClientsTab
              clients={(switchClients as SwitchClient[] | undefined) || []}
              isLoading={isClientsLoading}
              error={clientsError}
              onRetry={() => void refetchClients()}
            />
          </TabsContent>

          {/* ═══ Diagnostics Tab ═══ */}
          <TabsContent value="diagnostics" className="space-y-4">
            <DiagnosticsTab
              selectedSwitchId={selectedSwitch?.id}
              totalPorts={selectedSwitch?.total_ports}
              toast={toast}
            />
          </TabsContent>

          {/* ═══ Advanced Tab ═══ */}
          <TabsContent value="advanced" className="space-y-4">
            <AdvancedTab selectedSwitchId={selectedSwitch?.id} toast={toast} />
          </TabsContent>
        </Tabs>

        {/* Port Configuration Dialog */}
        {portEdit && portForm && (
        <Dialog open={portDialogOpen} onOpenChange={setPortDialogOpen}>
          <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>{t('SwitchesPage.portDialog.title', { name: selectedPort?.port_name })}</DialogTitle>
              <DialogDescription>
                {t('SwitchesPage.portDialog.description')}
              </DialogDescription>
            </DialogHeader>
            <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); void handlePortSave(); }}>
            {servedPort?.uncertain && (
              <p role="status" className="rounded-md border border-warning/40 px-3 py-2 text-sm text-foreground">
                {t('SwitchesPage.portDialog.uncertain')}
              </p>
            )}

            <Tabs defaultValue="general" className="w-full">
              <TabsList className="grid w-full grid-cols-4">
                <TabsTrigger value="general">{t('SwitchesPage.portDialog.tabs.general')}</TabsTrigger>
                <TabsTrigger value="vlan">{t('SwitchesPage.portDialog.tabs.vlan')}</TabsTrigger>
                <TabsTrigger value="poe">{t('SwitchesPage.portDialog.tabs.poe')}</TabsTrigger>
                <TabsTrigger value="security">{t('SwitchesPage.portDialog.tabs.security')}</TabsTrigger>
              </TabsList>

              <TabsContent value="general" className="space-y-4">
                <div className="space-y-2">
                  <Label>{t('SwitchesPage.portDialog.portName')}</Label>
                  <Input aria-label={t('SwitchesPage.portDialog.portName')}
                    value={portForm.name}
                    onChange={(e) => setPort({ name: e.target.value })}
                  />
                </div>
                <div className="flex items-center justify-between">
                  <Label>{t('SwitchesPage.portDialog.portEnabled')}</Label>
                  <Switch aria-label={t('SwitchesPage.portDialog.portEnabled')}
                    checked={portForm.enabled}
                    onCheckedChange={(checked) => setPort({ enabled: checked })}
                  />
                </div>
                <div className="flex items-center justify-between">
                  <div>
                    <Label>{t('SwitchesPage.portDialog.flowControl')}</Label>
                    <p className="text-xs text-muted-foreground">{t('SwitchesPage.portDialog.flowControlHint')}</p>
                  </div>
                  <PortToggle label={t('SwitchesPage.portDialog.flowControl')}
                    reported={portEdit.was.flow_control} value={portForm.flow_control}
                    onChange={(on) => setPort({ flow_control: on })}
                  />
                </div>
                <PortFacts
                  hint={t('SwitchesPage.portDialog.shownOnly')}
                  // 1500 is what the server fills in when it does not know it.
                  facts={[[t('SwitchesPage.portDialog.mtu'), servedPort?.mtu && servedPort.mtu !== 1500 ? String(servedPort.mtu) : t('SwitchesPage.portDialog.notReported')]]}
                />
              </TabsContent>

              <TabsContent value="vlan" className="space-y-4">
                <div className="space-y-2">
                  <Label>{t('SwitchesPage.portDialog.vlanMode')}</Label>
                  <Select
                    value={portForm.vlan_mode ?? ''}
                    onValueChange={(v) => setPort({ vlan_mode: v })}
                  >
                    <SelectTrigger aria-label={t('SwitchesPage.portDialog.vlanMode')}>
                      <SelectValue placeholder={t('SwitchesPage.portDialog.notReported')} />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="access">{t('SwitchesPage.portDialog.vlanModeAccess')}</SelectItem>
                      <SelectItem value="trunk">{t('SwitchesPage.portDialog.vlanModeTrunk')}</SelectItem>
                      <SelectItem value="hybrid">{t('SwitchesPage.portDialog.vlanModeHybrid')}</SelectItem>
                    </SelectContent>
                  </Select>
                  <p className="text-xs text-muted-foreground">
                    {t(portEdit.was.vlan_mode === null ? 'SwitchesPage.portDialog.vlansNotReported' : 'SwitchesPage.portDialog.vlanModeHint')}
                  </p>
                </div>

                <div className="space-y-2">
                  <Label>{t('SwitchesPage.portDialog.nativeVlan')}</Label>
                  <IntegerInput aria-label={t('SwitchesPage.portDialog.nativeVlan')}
                    min={1}
                    max={4094}
                    value={portForm.native_vlan}
                    placeholder={t('SwitchesPage.portDialog.notReported')}
                    onValueChange={(n) => setPort({ native_vlan: n })}
                  />
                  {portIssue?.field === 'native' && (
                    <p className="text-xs text-destructive">{t('SwitchesPage.portDialog.nativeVlanNeeded')}</p>
                  )}
                </div>

                {portForm.vlan_mode !== 'access' && portEdit.was.tagged_known !== 'list' && (
                  <div className="space-y-1">
                    <Label>{t('SwitchesPage.portDialog.taggedVlans')}</Label>
                    <p className="text-sm text-muted-foreground">
                      {t(portEdit.was.tagged_known === 'all' ? 'SwitchesPage.portDialog.taggedAll' : 'SwitchesPage.portDialog.taggedUnknown')}
                    </p>
                  </div>
                )}
                {portForm.vlan_mode !== 'access' && portEdit.was.tagged_known === 'list' && (
                  <div className="space-y-2">
                    <Label>{t('SwitchesPage.portDialog.taggedVlans')}</Label>
                    <Input aria-label={t('SwitchesPage.portDialog.taggedVlans')}
                      placeholder={t('SwitchesPage.portDialog.taggedVlansPlaceholder')}
                      value={portForm.tagged_vlans}
                      onChange={(e) => setPort({ tagged_vlans: e.target.value })}
                      aria-invalid={badTaggedVlan !== undefined}
                      aria-describedby={badTaggedVlan !== undefined ? 'port-tagged-vlans-problem' : undefined}
                    />
                    {badTaggedVlan !== undefined && (
                      <p id="port-tagged-vlans-problem" className="text-xs text-destructive">
                        {t('SwitchesPage.portDialog.badVlan', { value: badTaggedVlan })}
                      </p>
                    )}
                  </div>
                )}

              </TabsContent>

              <TabsContent value="poe" className="space-y-4">
                <div className="flex items-center justify-between">
                  <Label>{t('SwitchesPage.portDialog.poeEnabled')}</Label>
                  <PortToggle label={t('SwitchesPage.portDialog.poeEnabled')}
                    reported={portEdit.was.poe_enabled} value={portForm.poe_enabled}
                    onChange={(on) => setPort({ poe_enabled: on })}
                  />
                </div>

                <PortFacts
                  hint={t('SwitchesPage.portDialog.shownOnly')}
                  facts={[[
                    t('SwitchesPage.portDialog.powerLimit'),
                    servedPort?.poe_config?.power_limit != null ? String(servedPort.poe_config.power_limit) : t('SwitchesPage.portDialog.notReported'),
                  ]]}
                />
              </TabsContent>

              <TabsContent value="security" className="space-y-4">
                <div className="flex items-center justify-between">
                  <div>
                    <Label>{t('SwitchesPage.portDialog.rateLimiting')}</Label>
                    <p className="text-xs text-muted-foreground">{t('SwitchesPage.portDialog.rateLimitingHint')}</p>
                  </div>
                  <PortToggle label={t('SwitchesPage.portDialog.rateLimiting')}
                    reported={null} value={portForm.rate_limit_enabled}
                    onChange={(on) => setPort({ rate_limit_enabled: on })}
                  />
                </div>
                {portForm.rate_limit_enabled && (
                  <div className="grid grid-cols-2 gap-3 pl-2">
                    <p className={cn('col-span-2 text-xs', portIssue?.field === 'rate' ? 'text-destructive' : 'text-muted-foreground')}>
                      {t('SwitchesPage.portDialog.rateHint', { min: MIN_RATE })}
                    </p>
                    <div className="space-y-1">
                      <Label className="text-xs">{t('SwitchesPage.portDialog.ingress')}</Label>
                      <IntegerInput aria-label={t('SwitchesPage.portDialog.ingress')}
                        min={0}
                        max={10000000}
                        value={portForm.rate_limit_ingress}
                        onValueChange={(n) => setPort({ rate_limit_ingress: n })}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label className="text-xs">{t('SwitchesPage.portDialog.egress')}</Label>
                      <IntegerInput aria-label={t('SwitchesPage.portDialog.egress')}
                        min={0}
                        max={10000000}
                        value={portForm.rate_limit_egress}
                        onValueChange={(n) => setPort({ rate_limit_egress: n })}
                      />
                    </div>
                  </div>
                )}

                <div className="flex items-center justify-between">
                  <div>
                    <Label>{t('SwitchesPage.portDialog.stormControl')}</Label>
                    <p className="text-xs text-muted-foreground">{t('SwitchesPage.portDialog.stormControlOffOnly')}</p>
                  </div>
                  <PortToggle label={t('SwitchesPage.portDialog.stormControl')} offOnly
                    reported={null} value={portForm.storm_control_enabled}
                    onChange={(on) => setPort({ storm_control_enabled: on === null ? null : false })}
                  />
                </div>
                <div className="flex items-center justify-between">
                  <div>
                    <Label>{t('SwitchesPage.portDialog.portIsolation')}</Label>
                    <p className="text-xs text-muted-foreground">{t('SwitchesPage.portDialog.portIsolationHint')}</p>
                  </div>
                  <PortToggle label={t('SwitchesPage.portDialog.portIsolation')}
                    reported={null} value={portForm.isolation_enabled}
                    onChange={(on) => setPort({ isolation_enabled: on })}
                  />
                </div>
              </TabsContent>
            </Tabs>

            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setPortDialogOpen(false)}>
                {t('SwitchesPage.actions.cancel')}
              </Button>
              <Button type="submit" disabled={!mayWrite || !portCanSave}>
                {portSaving && <RefreshCw className="mr-2 h-4 w-4 animate-spin" />}
                {t('SwitchesPage.actions.saveChanges')}
              </Button>
            </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>
        )}

        {/* LAG Create/Edit Dialog */}
        <Dialog open={lagDialogOpen || !!editingLag} onOpenChange={(open) => {
          if (!open) { setLagDialogOpen(false); setEditingLag(null); }
        }}>
          <DialogContent className="max-w-lg">
            <DialogHeader>
              <DialogTitle>{editingLag ? t('SwitchesPage.lagDialog.editTitle') : t('SwitchesPage.lagDialog.createTitle')}</DialogTitle>
              <DialogDescription>
                {editingLag ? t('SwitchesPage.lagDialog.editDescription') : t('SwitchesPage.lagDialog.createDescription')}
              </DialogDescription>
            </DialogHeader>
            <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); if (editingLag) {
                    lagUpdateMutation.mutate({ lagId: editingLag.lag_id, data: lagChanges });
                  } else {
                    lagCreateMutation.mutate(lagForm);
                  } }}>
            <div className="space-y-4">
              <div className="space-y-2">
                <Label>{t('SwitchesPage.lagDialog.name')}<RequiredMark /></Label>
                <Input required aria-label={t('SwitchesPage.lagDialog.name')}
                  value={lagForm.name}
                  onChange={(e) => setLagForm(f => ({ ...f, name: e.target.value }))}
                  placeholder={t('SwitchesPage.lagDialog.namePlaceholder')}
                />
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label>{t('SwitchesPage.lagDialog.mode')}</Label>
                  <Select value={lagForm.mode} onValueChange={(v) => setLagForm(f => ({ ...f, mode: v as 'lacp' | 'static' }))}>
                    <SelectTrigger aria-label={t('SwitchesPage.lagDialog.mode')}><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="lacp">LACP (802.3ad)</SelectItem>
                      <SelectItem value="static">{t('SwitchesPage.lagDialog.modeStatic')}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                {lagForm.mode === 'lacp' && (
                  <div className="space-y-2">
                    <Label>{t('SwitchesPage.lagDialog.lacpMode')}</Label>
                    <Select value={lagForm.lacp_mode} onValueChange={(v) => setLagForm(f => ({ ...f, lacp_mode: v as 'active' | 'passive' }))}>
                      <SelectTrigger aria-label={t('SwitchesPage.lagDialog.lacpMode')}><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="active">{t('SwitchesPage.lagDialog.lacpActive')}</SelectItem>
                        <SelectItem value="passive">{t('SwitchesPage.lagDialog.lacpPassive')}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                )}
              </div>
              <div className="space-y-2">
                <Label>{t('SwitchesPage.lagDialog.memberPorts')}</Label>
                <div className="grid grid-cols-4 md:grid-cols-8 gap-1">
                  {ports.map((port) => (
                    <Button type="button"
                      key={port.port_index}
                      variant={lagForm.member_ports.includes(port.port_index) ? "default" : "outline"}
                      size="sm"
                      className="h-8 w-full text-xs"
                      onClick={() => setLagForm(f => ({
                        ...f,
                        member_ports: f.member_ports.includes(port.port_index)
                          ? f.member_ports.filter(p => p !== port.port_index)
                          : [...f.member_ports, port.port_index].sort((a, b) => a - b),
                      }))}
                    >
                      {port.port_index}
                    </Button>
                  ))}
                </div>
                <p className="text-xs text-muted-foreground">
                  {t('SwitchesPage.lagDialog.selected', { ports: lagForm.member_ports.length > 0 ? lagForm.member_ports.join(', ') : t('SwitchesPage.lagDialog.none') })}
                </p>
              </div>
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => { setLagDialogOpen(false); setEditingLag(null); }}>
                {t('SwitchesPage.actions.cancel')}
              </Button>
              <Button
                disabled={!lagForm.name || lagForm.member_ports.length < 2 || lagCreateMutation.isPending || lagUpdateMutation.isPending
                  || (!!editingLag && Object.keys(lagChanges).length === 0)}
                type="submit"
              >
                {(lagCreateMutation.isPending || lagUpdateMutation.isPending) && (
                  <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                )}
                {editingLag ? t('SwitchesPage.actions.update') : t('SwitchesPage.actions.create')}
              </Button>
            </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>

        {/* LAG Delete Confirmation */}
        <Dialog open={!!lagDeleteConfirm} onOpenChange={(open) => { if (!open) setLagDeleteConfirm(null); }}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>{t('SwitchesPage.lagDelete.title')}</DialogTitle>
              <DialogDescription>
                {t('SwitchesPage.lagDelete.description', { name: lagDeleteConfirm?.name })}
              </DialogDescription>
            </DialogHeader>
            <DialogFooter>
              <Button variant="outline" onClick={() => setLagDeleteConfirm(null)}>{t('SwitchesPage.actions.cancel')}</Button>
              <Button
                variant="destructive"
                disabled={lagDeleteMutation.isPending}
                onClick={() => lagDeleteConfirm && lagDeleteMutation.mutate(lagDeleteConfirm.lag_id)}
              >
                {lagDeleteMutation.isPending && <RefreshCw className="mr-2 h-4 w-4 animate-spin" />}
                {t('SwitchesPage.actions.delete')}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Port Profile Create/Edit Dialog */}
        <Dialog open={profileDialogOpen} onOpenChange={(open) => {
          if (!open) { setProfileDialogOpen(false); setEditingProfileId(null); }
        }}>
          <DialogContent className="max-w-lg">
            <DialogHeader>
              <DialogTitle>
                {editingProfileId ? t('ProfilesTab.actions.edit') : t('ProfilesTab.actions.createProfile')}
              </DialogTitle>
              <DialogDescription>
                {t(profilesReachSwitch ? 'ProfilesTab.empty.descriptionWrites' : 'ProfilesTab.empty.description')}
              </DialogDescription>
            </DialogHeader>
            <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); submitProfile(); }}>
            <div className="space-y-4">
              <div className="space-y-2">
                <Label>{t('SwitchesPage.lagDialog.name')}<RequiredMark /></Label>
                <Input required aria-label={t('SwitchesPage.lagDialog.name')}
                  value={profileForm.name}
                  onChange={(e) => setProfileForm(f => ({ ...f, name: e.target.value }))}
                  placeholder={t('SwitchesPage.lagDialog.namePlaceholder')}
                />
              </div>
              <div className="space-y-2">
                <Label>{t('SwitchesPage.portDialog.descriptionLabel')}</Label>
                <Textarea aria-label={t('SwitchesPage.portDialog.descriptionLabel')}
                  value={profileForm.description}
                  onChange={(e) => setProfileForm(f => ({ ...f, description: e.target.value }))}
                  placeholder={t('SwitchesPage.portDialog.descriptionPlaceholder')}
                />
              </div>
              <div className="space-y-2">
                <Label>{t('ProfilesTab.fields.profileType')}</Label>
                <Select value={profileForm.profile_type} onValueChange={(v) => setProfileForm(f => ({ ...f, profile_type: v }))}>
                  <SelectTrigger aria-label={t('ProfilesTab.fields.profileType')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {PROFILE_TYPES.map((type) => (
                      <SelectItem key={type} value={type}>{t(`ProfilesTab.types.${type}`)}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label>{t('SwitchesPage.portDialog.nativeVlan')}</Label>
                  <IntegerInput aria-label={t('SwitchesPage.portDialog.nativeVlan')}
                    min={1} max={4094}
                    value={profileForm.native_vlan ? Number(profileForm.native_vlan) : null}
                    onValueChange={(n) => setProfileForm(f => ({ ...f, native_vlan: String(n) }))}
                    onClear={() => setProfileForm(f => ({ ...f, native_vlan: '' }))}
                    placeholder={t('SwitchesPage.portDialog.optional')}
                  />
                </div>
                <div className="space-y-2">
                  <Label>{t('SwitchesPage.portDialog.voiceVlan')}</Label>
                  <IntegerInput aria-label={t('SwitchesPage.portDialog.voiceVlan')}
                    min={1} max={4094}
                    value={profileForm.voice_vlan ? Number(profileForm.voice_vlan) : null}
                    onValueChange={(n) => setProfileForm(f => ({ ...f, voice_vlan: String(n) }))}
                    onClear={() => setProfileForm(f => ({ ...f, voice_vlan: '' }))}
                    placeholder={t('SwitchesPage.portDialog.optional')}
                  />
                </div>
              </div>
              <div className="space-y-2">
                <Label>{t('SwitchesPage.portDialog.taggedVlans')}</Label>
                <Input aria-label={t('SwitchesPage.portDialog.taggedVlans')}
                  value={profileForm.tagged_vlans}
                  onChange={(e) => setProfileForm(f => ({ ...f, tagged_vlans: e.target.value }))}
                  placeholder={profiles?.find((p) => p.id === editingProfileId)?.tagged_mode === 'all'
                    ? t('ProfilesTab.fields.allVlans') : t('SwitchesPage.portDialog.taggedVlansPlaceholder')}
                  aria-invalid={badProfileVlan !== undefined}
                  aria-describedby={badProfileVlan !== undefined ? 'profile-tagged-vlans-problem' : undefined}
                />
                {badProfileVlan !== undefined && (
                  <p id="profile-tagged-vlans-problem" className="text-xs text-destructive">
                    {t('SwitchesPage.portDialog.badVlan', { value: badProfileVlan })}
                  </p>
                )}
              </div>
              <div className="flex items-center justify-between">
                <Label>{t('SwitchesPage.portDialog.poeEnabled')}</Label>
                <PortToggle label={t('SwitchesPage.portDialog.poeEnabled')} keepLabel={t('ProfilesTab.leaveAsIs')}
                  reported={null} value={profileForm.poe_enabled}
                  onChange={(v) => setProfileForm(f => ({ ...f, poe_enabled: v }))}
                />
              </div>
              <div className="flex items-center justify-between">
                <Label>STP</Label>
                <PortToggle label="STP" keepLabel={t('ProfilesTab.leaveAsIs')}
                  reported={null} value={profileForm.stp_enabled}
                  onChange={(v) => setProfileForm(f => ({ ...f, stp_enabled: v }))}
                />
              </div>
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => { setProfileDialogOpen(false); setEditingProfileId(null); }}>
                {t('SwitchesPage.actions.cancel')}
              </Button>
              <Button
                disabled={!profileForm.name.trim() || badProfileVlan !== undefined || profileUnchanged || profileCreateMutation.isPending || profileUpdateMutation.isPending}
                type="submit"
              >
                {(profileCreateMutation.isPending || profileUpdateMutation.isPending) && (
                  <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                )}
                {editingProfileId ? t('SwitchesPage.actions.update') : t('SwitchesPage.actions.create')}
              </Button>
            </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>

        {/* Apply Profile to selected ports */}
        <Dialog open={applyProfileDialogOpen} onOpenChange={(open) => {
          if (!open) { setApplyProfileDialogOpen(false); setApplyProfileId(''); }
        }}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>{t('SwitchesPage.applyProfile.title')}</DialogTitle>
              <DialogDescription>
                {t('SwitchesPage.applyProfile.description', { count: selectedPortIdsForProfile.length })}{' '}
                {t(profilesReachSwitch ? 'SwitchesPage.applyProfile.writes' : 'SwitchesPage.applyProfile.recordOnly')}
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-4">
              <div className="space-y-2">
                <Label>{t('SwitchesPage.applyProfile.profileLabel')}</Label>
                <Select value={applyProfileId} onValueChange={setApplyProfileId}>
                  <SelectTrigger aria-label={t('SwitchesPage.applyProfile.profileLabel')}>
                    <SelectValue placeholder={t('SwitchesPage.applyProfile.profilePlaceholder')} />
                  </SelectTrigger>
                  <SelectContent>
                    {(profiles || []).map((p) => (
                      <SelectItem key={p.id} value={p.id}>{p.name}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                {(!profiles || profiles.length === 0) && (
                  <p className="text-xs text-muted-foreground">{t('SwitchesPage.applyProfile.noProfiles')}</p>
                )}
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => { setApplyProfileDialogOpen(false); setApplyProfileId(''); }}>
                {t('SwitchesPage.actions.cancel')}
              </Button>
              <Button
                disabled={!applyProfileId || selectedPortIdsForProfile.length === 0 || applyProfileMutation.isPending}
                onClick={() => { void handleApplyProfile(); }}
              >
                {applyProfileMutation.isPending && <RefreshCw className="mr-2 h-4 w-4 animate-spin" />}
                {t('SwitchesPage.applyProfile.apply')}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Port Profile Delete Confirmation */}
        <Dialog open={!!profileDeleteConfirm} onOpenChange={(open) => { if (!open) setProfileDeleteConfirm(null); }}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>{t('ProfilesTab.actions.delete')}</DialogTitle>
              <DialogDescription>
                {t('ProfilesTab.deleteQuestion', { name: profileDeleteConfirm?.name })}
              </DialogDescription>
            </DialogHeader>
            <DialogFooter>
              <Button variant="outline" onClick={() => setProfileDeleteConfirm(null)}>{t('SwitchesPage.actions.cancel')}</Button>
              <Button
                variant="destructive"
                disabled={profileDeleteMutation.isPending}
                onClick={() => profileDeleteConfirm && profileDeleteMutation.mutate(profileDeleteConfirm.id)}
              >
                {profileDeleteMutation.isPending && <RefreshCw className="mr-2 h-4 w-4 animate-spin" />}
                {t('SwitchesPage.actions.delete')}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
    );
  }

  // Switch list view
  return (
    <div className="space-y-6">
        {/* Header */}
        <PageHeader
          title={t('SwitchesPage.header.title')}
          description={t('SwitchesPage.header.description')}
          icon={Network}
          onRefresh={() => _refetchSwitches()}
          refreshing={switchesLoading}
          secondaryActions={[{ label: t('SwitchesPage.actions.export'), icon: Download, onClick: handleExportSwitches }]}
          primaryAction={mayDiscover ? {
            label: t('SwitchesPage.actions.addSwitch'),
            icon: Plus,
            onClick: () => navigate('/discovery'),
          } : undefined}
        />

      {/* Error State */}
      {switchesError && (
        <ErrorState
          error={switchesFailure}
          message={t('SwitchesPage.errorState.message')}
          onRetry={() => _refetchSwitches()}
        />
      )}

      {/* Summary */}
      {!switchesError && switches && (
        <StatsGrid
          columns={4}
          isLoading={switchesLoading}
          stats={[
            {
              title: t('SwitchesPage.stats.totalSwitches'),
              value: switches.length,
              icon: Network,
              variant: 'primary',
              description: t('SwitchesPage.stats.onlineCount', { count: switches.filter((s) => s.status === 'online').length }),
            },
            {
              title: t('SwitchesPage.stats.activePorts'),
              value: `${switches.reduce((sum, s) => sum + s.ports_up, 0)} / ${switches.reduce((sum, s) => sum + s.total_ports, 0)}`,
              icon: Activity,
              variant: 'info',
              description: t('SwitchesPage.stats.portsUpTotal'),
            },
            {
              title: t('SwitchesPage.stats.poePower'),
              value: `${formatDecimal(switches.reduce((sum, s) => sum + s.poe_used, 0), 1)}W`,
              icon: Zap,
              variant: 'warning',
              description: t('SwitchesPage.stats.ofBudget', { budget: switches.reduce((sum, s) => sum + s.poe_budget, 0) }),
            },
            {
              title: t('SwitchesPage.stats.portProfiles'),
              value: profiles?.length || 0,
              icon: Copy,
              variant: 'default',
              description: t('SwitchesPage.stats.portsUsing', { count: profiles?.reduce((sum, p) => sum + p.ports_using, 0) || 0 }),
            },
          ]}
        />
      )}

      {/* Empty State */}
      {/* A failed read has its own error above; empty is only what the server answered. */}
      {!switchesLoading && !switchesError && (!switches || switches.length === 0) && (
        <EmptyState
          icon={Network}
          title={t('SwitchesPage.empty.title')}
          description={t('SwitchesPage.empty.description')}
          variant="card"
        />
      )}

      {/* Switch List */}
      {switches && switches.length > 0 && (
      <div className="space-y-4">
        {switches.map((sw) => (
          <Card key={sw.id} className="overflow-hidden">
            <Collapsible
              open={expandedSwitches.includes(sw.id)}
              onOpenChange={() => toggleSwitchExpand(sw.id)}
            >
              <CollapsibleTrigger asChild>
                <CardHeader className="cursor-pointer hover:bg-muted/50">
                  {/* At phone width the name and model take the full row and
                      the status and Manage go below; side by side, the name
                      wrapped one word per line and the card clipped Manage. */}
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between" data-testid="switch-row-header">
                    <div className="flex items-center gap-3 sm:gap-4 min-w-0">
                      {expandedSwitches.includes(sw.id) ? (
                        <ChevronDown className="h-5 w-5 shrink-0" />
                      ) : (
                        <ChevronRight className="h-5 w-5 shrink-0" />
                      )}
                      <Network className="hidden sm:block h-8 w-8 shrink-0 text-muted-foreground" />
                      <div className="min-w-0">
                        <CardTitle className="text-base sm:text-xl truncate" title={sw.name}>{sw.name}</CardTitle>
                        <CardDescription className="truncate">
                          {vendorLabel(sw.vendor)} {sw.model} • {sw.site_name}
                        </CardDescription>
                      </div>
                    </div>
                    <div className="flex items-center justify-between gap-4 pl-8 sm:pl-0 shrink-0">
                      <div className="sm:text-right">
                        <div className="flex items-center gap-2 sm:justify-end">
                          <div className={`h-2 w-2 rounded-full ${getStatusColor(sw.status)}`} />
                          <span>{statusText(t, sw.status)}</span>
                        </div>
                        <div className="text-sm text-muted-foreground whitespace-nowrap">
                          {t('SwitchesPage.list.portsUp', { count: sw.total_ports, up: sw.ports_up, total: sw.total_ports })}
                        </div>
                      </div>
                      <Button
                        variant="outline"
                        onClick={(e) => {
                          e.stopPropagation();
                          selectSwitch(sw);
                        }}
                      >
                        {t('SwitchesPage.actions.manage')}
                      </Button>
                    </div>
                  </div>
                </CardHeader>
              </CollapsibleTrigger>

              <CollapsibleContent>
                <CardContent className="pt-0">
                  <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4 py-4 border-t">
                    <div>
                      <span className="text-sm text-muted-foreground">{t('SwitchesPage.list.uptime')}</span>
                      <div className="font-medium">{formatUptime(sw.uptime)}</div>
                    </div>
                    <div>
                      <span className="text-sm text-muted-foreground">{t('SwitchesPage.list.cpu')}</span>
                      <div className="font-medium">{formatPercent(sw.cpu_usage)}</div>
                    </div>
                    <div>
                      <span className="text-sm text-muted-foreground">{t('SwitchesPage.list.memory')}</span>
                      <div className="font-medium">{formatPercent(sw.memory_usage)}</div>
                    </div>
                    <div>
                      <span className="text-sm text-muted-foreground">{t('SwitchesPage.list.poe')}</span>
                      <div className="font-medium">{formatDecimal(sw.poe_used, 1)}W / {sw.poe_budget}W</div>
                    </div>
                    <div>
                      <span className="text-sm text-muted-foreground">{t('SwitchesPage.list.firmware')}</span>
                      <div className="flex items-center gap-1">
                        <span className="font-medium">{sw.firmware_version}</span>
                        {sw.update_available && (
                          <Badge variant="secondary" className="text-xs">{t('SwitchesPage.list.update')}</Badge>
                        )}
                      </div>
                    </div>
                    <div>
                      <span className="text-sm text-muted-foreground">{t('SwitchesPage.list.vlans')}</span>
                      <div className="font-medium">{sw.vlans_configured}</div>
                    </div>
                  </div>

                  {/* Mini port visualization */}
                  <div className="pt-4 border-t">
                    <div className="text-sm text-muted-foreground mb-2">{t('SwitchesPage.list.portStatus')}</div>
                    <div className="flex gap-1 flex-wrap">
                      {/* Up ports (green) */}
                      {Array.from({ length: sw.ports_up }, (_, i) => (
                        <div
                          key={`up-${i}`}
                          className="h-4 w-4 rounded bg-success"
                          title={t('SwitchesPage.list.portUp')}
                        />
                      ))}
                      {/* Down ports (yellow) */}
                      {Array.from({ length: sw.ports_down }, (_, i) => (
                        <div
                          key={`down-${i}`}
                          className="h-4 w-4 rounded bg-warning"
                          title={t('SwitchesPage.list.portDown')}
                        />
                      ))}
                      {/* Disabled ports (gray) */}
                      {Array.from({ length: sw.ports_disabled }, (_, i) => (
                        <div
                          key={`disabled-${i}`}
                          className="h-4 w-4 rounded bg-muted-foreground"
                          title={t('SwitchesPage.list.portDisabled')}
                        />
                      ))}
                    </div>
                  </div>
                </CardContent>
              </CollapsibleContent>
            </Collapsible>
          </Card>
        ))}
      </div>
      )}
    </div>
  );
}
