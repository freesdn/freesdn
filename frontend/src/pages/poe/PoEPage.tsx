// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import { motion } from 'framer-motion';
import {
  Zap,
  Power,
  AlertTriangle,
  Settings,
  MoreVertical,
  Clock,
  ToggleLeft,
  ToggleRight,
  Activity,
  Calendar,
  Plus,
  Trash2,
  Edit,
  RefreshCw,
  Ban,
  Info,
} from 'lucide-react';
import { PageHeader, PageTabs, type PageTab } from '@/components/layout';
import { ViewOnlyNote, useMayWrite } from '@/components/auth/writeAccess';
import { useAuthStore } from '@/stores/authStore';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { DefaultEmptyState } from '@/components/ui/data-table';
import { SearchBar } from '@/components/ui/search-bar';
import { Badge } from '@/components/ui/badge';
import { EmptyState, ErrorState, FailedRead } from '@/components/ui/empty-state';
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
import { Progress } from '@/components/ui/progress';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import { poeApi, getApiErrorMessage, type PoEPortStatus } from '@/lib/api';
import { forgetPorts } from '@/lib/api/deviceLists';
import { useToastHelpers } from '@/components/ui/toast';
import { useDeviceCapabilities } from '@/hooks/useDeviceCapabilities';
import { useConfirm } from '@/hooks';
import { formatDateTime } from '@/lib/formatLocale';
import { statusText, humanizeValue } from '@/lib/statusText';
import { PortFacts } from '@/pages/switches/PortFacts';
import { formatDecimal } from '@/lib/number';
import { pressable, PRESSABLE_FOCUS } from '@/lib/pressable';
import { Skeleton } from '@/components/ui/skeleton';

// Types
// Null for what the switch did not say, as for its budget and use.
type PoEPort = PoEPortStatus;

// Backend PoEScheduleDetailOut shape (poe.py). The shared lib `PoESchedule`
// type lags this contract (is_enabled/start_time/end_time/action/...), so we
// read the real backend fields here to avoid the blank-card / always-off drift.
interface PoEScheduleDetail {
  id: string;
  name: string;
  enabled: boolean;
  device_id?: string | null;
  device_group_id?: string | null;
  port_numbers: number[];
  power_off_time: string;
  power_on_time: string;
  days_of_week: number[];
  timezone: string;
  last_action?: string | null;
  last_action_at?: string | null;
}



// Helper functions
type TFunc = (key: string, options?: Record<string, unknown>) => string;

const getPdTypeLabel = (t: TFunc, type?: string) => {
  const labels: Record<string, string> = {
    access_point: t('PoEPage.pdTypes.access_point'),
    camera: t('PoEPage.pdTypes.camera'),
    ip_phone: t('PoEPage.pdTypes.ip_phone'),
    iot: t('PoEPage.pdTypes.iot'),
  };
  return type ? labels[type] || type : t('PoEPage.pdTypes.unknown');
};

const getStatusColor = (status: string) => {
  switch (status) {
    case 'delivering':
      return 'bg-success';
    case 'searching':
      return 'bg-warning';
    case 'fault':
      return 'bg-destructive';
    default:
      return 'bg-muted-foreground';
  }
};

const getModeLabel = (t: TFunc, mode: string | null) => {
  const labels: Record<string, string> = {
    auto: t('PoEPage.modes.auto'),
    poe: '802.3af (15.4W)',
    'poe+': '802.3at (30W)',
    'poe++': '802.3bt (60W)',
    passive24: t('PoEPage.modes.passive24'),
    passive48: t('PoEPage.modes.passive48'),
    disabled: t('PoEPage.modes.disabled'),
  };
  return labels[mode ?? ''] ?? statusText(t, mode);
};

/** Watts, or "-" when the switch did not report them: "0.0W" would be a reading. */
const watts = (value: number | null | undefined) => (value == null ? '-' : `${formatDecimal(value, 1)} W`);

/** The browser's IANA time zone. */
const browserZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';

export default function PoEPage() {
  const { t } = useTranslation('poe');
  // The server's rules (poe.py): a port takes network:write at its site, as on the switch page; a schedule may name
  // ports of every site and stays with the organization's administrators.
  const mayWrite = useMayWrite('network:write');
  const maySchedule = useAuthStore((s) => !s.user || s.user.is_superuser || s.user.is_org_admin);
  const toast = useToastHelpers();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [selectedDevice, setSelectedDevice] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [portDialogOpen, setPortDialogOpen] = useState(false);
  const [scheduleDialogOpen, setScheduleDialogOpen] = useState(false);
  const [selectedPort, setSelectedPort] = useState<PoEPort | null>(null);
  const [bulkSelectMode, setBulkSelectMode] = useState(false);
  const [selectedPorts, setSelectedPorts] = useState<string[]>([]);

  // Site context
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // Fetch PoE switches from API
  const {
    data: switches,
    isLoading: switchesLoading,
    isError: isErrorSwitches,
    error: switchesError,
    refetch: refetchSwitches
  } = useQuery({
    queryKey: ['poe-switches', { siteId: selectedSiteId }],
    queryFn: async () => {
      const response = await poeApi.listSwitches(selectedSiteId || undefined);
      return response.data;
    },
    staleTime: 30000, // 30 seconds
  });

  // Fetch PoE ports from API
  const { 
    data: ports,
    isLoading: portsLoading,
    isError: isErrorPorts,
    error: portsError,
    refetch: refetchPorts
  } = useQuery({
    queryKey: ['poe-ports', selectedDevice, { siteId: selectedSiteId }],
    queryFn: async () => {
      const response = await poeApi.listPorts({
        device_id: selectedDevice || undefined,
        site_id: selectedSiteId || undefined,
      });
      return response.data;
    },
    staleTime: 30000,
  });

  // Fetch schedules from API
  const { 
    data: schedules,
    isLoading: schedulesLoading,
    isError: isErrorSchedules,
    error: schedulesError,
    refetch: refetchSchedules
  } = useQuery({
    queryKey: ['poe-schedules', { siteId: selectedSiteId }],
    queryFn: async () => {
      const response = await poeApi.listSchedules(selectedSiteId || undefined);
      return response.data;
    },
    staleTime: 60000,
  });

  const hasQueryError = isErrorSwitches || isErrorPorts || isErrorSchedules;
  const isRefreshing = switchesLoading || portsLoading;

  const handleRefresh = async () => {
    await Promise.all([
      refetchSwitches(),
      refetchPorts(),
      refetchSchedules(),
    ]);
  };

  // Port edit form state
  const [portForm, setPortForm] = useState({ poe_enabled: true });

  // Schedule form state.
  // start_time/end_time map to the backend power_off_time/power_on_time fields.
  const [editingScheduleId, setEditingScheduleId] = useState<string | null>(null);
  const [scheduleSaving, setScheduleSaving] = useState(false);
  const [scheduleForm, setScheduleForm] = useState({
    name: '',
    device_id: '',
    port_numbers: [] as number[],
    days_of_week: [0, 1, 2, 3, 4],
    start_time: '22:00',
    end_time: '06:00',
    action: 'disable',
    enabled: true,
    timezone: browserZone(),
  });

  // Ports for the device selected inside the Schedule dialog. Drives the
  // port multi-select so a created schedule always carries a real target the
  // Celery evaluator can act on (it skips schedules with no device + ports).
  const schedulePortsQuery = useQuery({
    queryKey: ['poe-schedule-device-ports', scheduleForm.device_id],
    queryFn: async () => {
      const response = await poeApi.getDevicePorts(scheduleForm.device_id);
      return response.data;
    },
    enabled: scheduleDialogOpen && !!scheduleForm.device_id,
    staleTime: 30000,
  });
  const { data: scheduleDevicePorts, isLoading: scheduleDevicePortsLoading } = schedulePortsQuery;

  // Use API data or fallback to empty arrays.
  // Cast schedules to the real backend shape (see PoEScheduleDetail note above).
  const devices = switches || [];
  const poeSchedulesList = (schedules as unknown as PoEScheduleDetail[]) || [];

  const usesKnown = devices.filter((d) => d.power_used != null);
  const totalPower = devices.length > 0 && usesKnown.length === 0 ? null : usesKnown.reduce((sum, d) => sum + (d.power_used ?? 0), 0);
  // The use is a share of the budget only when every switch reported both.
  const totalBudget = devices.every((d) => d.power_used != null && d.power_budget != null)
    ? devices.reduce((sum, d) => sum + (d.power_budget ?? 0), 0)
    : 0;
  const totalActivePorts = devices.reduce((sum, d) => sum + d.active_poe_ports, 0);
  // The server clears `near_budget` once a switch is over its budget.
  const devicesNearBudget = devices.filter(d => d.near_budget || d.over_budget).length;

  // Filter ports based on selection and search
  const filteredPorts = useMemo(() => {
    const poePortsList = ports ?? [];
    return poePortsList.filter(port => {
      if (selectedDevice && port.device_id !== selectedDevice) return false;
      if (searchQuery) {
        const query = searchQuery.toLowerCase();
        return (
          port.port_name.toLowerCase().includes(query) ||
          port.device_name.toLowerCase().includes(query) ||
          (port.pd_type && port.pd_type.toLowerCase().includes(query))
        );
      }
      return true;
    });
  }, [ports, selectedDevice, searchQuery]);

  // Capability check for selected device
  const {
    canPoeControl,
    getDisabledReason,
    isLoading: capsLoading,
    error: capsError,
    refetch: refetchCaps,
  } = useDeviceCapabilities(selectedDevice);
  
  // Determine if PoE controls should be shown for this device
  const showPoeControls = !selectedDevice || canPoeControl;
  const poeDisabledReason = selectedDevice ? getDisabledReason('port.poe_control') : undefined;

  const handlePortEdit = (port: PoEPort) => {
    setSelectedPort(port);
    setPortForm({ poe_enabled: port.poe_enabled });
    setPortDialogOpen(true);
  };

  // Only what was changed. The PoE mode and the power limit have no write on any switch FreeSDN manages.
  const portChanges: { poe_enabled?: boolean } = {};
  if (selectedPort && portForm.poe_enabled !== selectedPort.poe_enabled) portChanges.poe_enabled = portForm.poe_enabled;

  const handlePortSave = async () => {
    if (!selectedPort) return;

    try {
      // poeApi.updatePort (PATCH /poe/ports/{id}) is the wired backend route.
      // The previous devicePortsApi.setPoeState path posted to
      // /devices/{id}/ports/{n}/poe, which has no backend route -> silent 404.
      await poeApi.updatePort(selectedPort.port_id, portChanges);
      forgetPorts(queryClient);
      setPortDialogOpen(false);
      toast.success(t('PoEPage.toast.updated'));
    } catch (error) {
      toast.error(t('PoEPage.toast.updateFailed'), getApiErrorMessage(error));
    }
  };

  const handlePortReset = async (portId: string) => {
    try {
      // poeApi.cyclePort (POST /poe/ports/{id}/reset) is the wired route; the
      // old devicePortsApi.cyclePoePort path had no backend route (404).
      await poeApi.cyclePort(portId);
      forgetPorts(queryClient);
      toast.success(t('PoEPage.toast.reset'));
    } catch (error) {
      toast.error(t('PoEPage.toast.resetFailed'), getApiErrorMessage(error));
    }
  };

  // Only ticked ports the list shows: those of another switch, or hidden by the search, were switched off unseen.
  const shownSelection = filteredPorts.filter((port) => selectedPorts.includes(port.port_id));

  const handleBulkToggle = async (enabled: boolean) => {
    const chosen = shownSelection;
    if (chosen.length === 0) return;
    if (!enabled && !(await confirm({
      title: t('PoEPage.ports.bulk.confirmOff.title'),
      description: t('PoEPage.ports.bulk.confirmOff.body'),
      count: chosen.length,
      items: chosen.map((port) => `${port.device_name} · ${port.port_name}`),
      confirmLabel: t('PoEPage.ports.bulk.confirmOff.action'),
      destructive: true,
    }))) return;
    try {
      const { data } = await poeApi.bulkUpdate({
        port_ids: chosen.map((port) => port.port_id),
        poe_enabled: enabled,
      });
      forgetPorts(queryClient);
      // The server answers 200 with `success: false` and the reasons when a switch refused.
      const total = chosen.length;
      const updated = data?.ports_updated ?? (data?.success === false ? 0 : total);
      if (data?.success === false || updated < total) {
        toast.error(
          t('PoEPage.toast.bulkUpdateFailed'),
          t('PoEPage.toast.bulkPartial', { updated, total, reasons: (data?.warnings ?? []).join('; ') }).trim(),
        );
        return;
      }
      // Only clear the selection on success so a failed bulk toggle keeps the
      // ports selected and the operator can retry.
      setSelectedPorts([]);
      setBulkSelectMode(false);
      toast.success(t('PoEPage.toast.bulkUpdated', { count: updated }));
    } catch (error) {
      toast.error(t('PoEPage.toast.bulkUpdateFailed'), getApiErrorMessage(error));
    }
  };

  // --- Schedule handlers ---------------------------------------------------

  const resetScheduleForm = () => {
    setEditingScheduleId(null);
    setScheduleForm({
      name: '',
      device_id: '',
      port_numbers: [],
      days_of_week: [0, 1, 2, 3, 4],
      start_time: '22:00',
      end_time: '06:00',
      action: 'disable',
      enabled: true,
      timezone: browserZone(),
    });
  };

  const handleScheduleOpenCreate = () => {
    resetScheduleForm();
    setScheduleDialogOpen(true);
  };

  const handleScheduleOpenEdit = (schedule: PoEScheduleDetail) => {
    setEditingScheduleId(schedule.id);
    setScheduleForm({
      name: schedule.name,
      device_id: schedule.device_id ?? '',
      port_numbers: schedule.port_numbers ?? [],
      days_of_week: schedule.days_of_week ?? [],
      start_time: schedule.power_off_time || '22:00',
      end_time: schedule.power_on_time || '06:00',
      action: 'disable',
      enabled: schedule.enabled,
      timezone: schedule.timezone || 'UTC',
    });
    setScheduleDialogOpen(true);
  };

  const handleScheduleSave = async () => {
    setScheduleSaving(true);
    try {
      // Map FE form -> backend PoEScheduleCreateIn/UpdateIn contract.
      // device_id + port_numbers are the target the Celery evaluator acts on;
      // without them a schedule is permanently inert (evaluator skips it).
      const payload = {
        name: scheduleForm.name,
        enabled: scheduleForm.enabled,
        device_id: scheduleForm.device_id,
        port_numbers: scheduleForm.port_numbers,
        power_off_time: scheduleForm.start_time,
        power_on_time: scheduleForm.end_time,
        days_of_week: scheduleForm.days_of_week,
      };
      if (editingScheduleId) {
        await poeApi.updateSchedule(editingScheduleId, payload as never);
      } else {
        // Without a zone the server reads the times as UTC. An edit keeps the stored one.
        await poeApi.createSchedule(selectedSiteId || '', { ...payload, timezone: scheduleForm.timezone } as never);
      }
      queryClient.invalidateQueries({ queryKey: ['poe-schedules'] });
      setScheduleDialogOpen(false);
      resetScheduleForm();
      toast.success(t('PoEPage.toast.updated'));
    } catch (error) {
      toast.error(t('PoEPage.toast.updateFailed'), getApiErrorMessage(error));
    } finally {
      setScheduleSaving(false);
    }
  };

  const handleScheduleToggle = async (schedule: PoEScheduleDetail, enabled: boolean) => {
    try {
      await poeApi.updateSchedule(schedule.id, { enabled } as never);
      queryClient.invalidateQueries({ queryKey: ['poe-schedules'] });
    } catch (error) {
      toast.error(t('PoEPage.toast.updateFailed'), getApiErrorMessage(error));
    }
  };

  const handleScheduleDelete = async (schedule: PoEScheduleDetail) => {
    const ok = await confirm({
      title: t('PoEPage.schedules.confirmDelete.title', { name: schedule.name }),
      description: t('PoEPage.schedules.confirmDelete.body'),
      items: [schedule.name],
      confirmLabel: t('PoEPage.schedules.confirmDelete.action'),
      destructive: true,
    });
    if (!ok) return;
    try {
      await poeApi.deleteSchedule(schedule.id);
      queryClient.invalidateQueries({ queryKey: ['poe-schedules'] });
      toast.success(t('PoEPage.toast.updated'));
    } catch (error) {
      toast.error(t('PoEPage.toast.updateFailed'), getApiErrorMessage(error));
    }
  };

  const handlePortPoeToggle = async (port: PoEPort) => {
    try {
      await poeApi.updatePort(port.port_id, { poe_enabled: !port.poe_enabled });
      forgetPorts(queryClient);
      toast.success(t('PoEPage.toast.updated'));
    } catch (error) {
      toast.error(t('PoEPage.toast.updateFailed'), getApiErrorMessage(error));
    }
  };

  return (
    <div className="space-y-6">
        {/* Header */}
        <motion.div
          initial={{ opacity: 0, y: -20 }}
          animate={{ opacity: 1, y: 0 }}
        >
          <PageHeader
            title={t('PoEPage.header.title')}
            description={t('PoEPage.header.description')}
            icon={Zap}
            onRefresh={handleRefresh}
            refreshing={isRefreshing}
          />
        </motion.div>

        <ViewOnlyNote show={!mayWrite} />

        {hasQueryError && (
          <Card role="alert" className="border-destructive">
            <CardContent noOffset className="p-4 flex items-center gap-3">
              <AlertTriangle className="h-5 w-5 text-destructive" />
              <span className="text-sm">{t('PoEPage.errors.partialLoad')}</span>
            </CardContent>
          </Card>
        )}

        {/* Capability Warning Banner */}
        {selectedDevice && capsError && !capsLoading && (
          <ErrorState message={t('PoEPage.capability.notRead')} onRetry={() => refetchCaps()} />
        )}
        {selectedDevice && !canPoeControl && !capsLoading && !capsError && (
          <motion.div
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: 'auto' }}
            className="bg-warning/10 border border-warning/20 rounded-lg p-4"
          >
            <div className="flex items-center gap-3">
              <Ban className="h-5 w-5 text-warning" />
              <div>
                <p className="font-medium text-warning">{t('PoEPage.capability.title')}</p>
                <p className="text-sm text-warning/80">
                  {poeDisabledReason || t('PoEPage.capability.defaultReason')}
                </p>
              </div>
            </div>
          </motion.div>
        )}

      <StatsGrid
        columns={4}
        isLoading={switchesLoading}
        unavailable={isErrorSwitches && !switches}
        stats={[
          {
            title: t('PoEPage.stats.totalPower.title'),
            value: watts(totalPower),
            icon: Zap,
            variant: totalPower !== null && totalBudget > 0 && totalPower / totalBudget > 0.9 ? 'destructive' : 'warning',
            description: totalPower !== null && totalBudget > 0
              ? t('PoEPage.stats.totalPower.description', {
                  budget: totalBudget,
                  percent: ((totalPower / totalBudget) * 100).toFixed(0),
                })
              : totalPower !== null && usesKnown.length < devices.length
                ? t('PoEPage.stats.totalPower.answered', { count: devices.length, answered: usesKnown.length, total: devices.length })
                : '-',
          },
          {
            title: t('PoEPage.stats.activePorts.title'),
            value: totalActivePorts,
            icon: Power,
            variant: 'success',
            description: t('PoEPage.stats.activePorts.description'),
          },
          {
            title: t('PoEPage.stats.switches.title'),
            value: devices.length,
            icon: Activity,
            variant: 'info',
            description: t('PoEPage.stats.switches.description', {
              count: devices.filter((d) => d.fault_poe_ports > 0).length,
            }),
          },
          {
            title: t('PoEPage.stats.budgetWarnings.title'),
            value: devicesNearBudget,
            icon: AlertTriangle,
            variant: devicesNearBudget > 0 ? 'warning' : 'default',
            description: t('PoEPage.stats.budgetWarnings.description'),
          },
        ]}
      />

      {/* Main Content */}
      <PageTabs
        basePath="/poe"
        tabs={[
          {
            value: 'devices',
            label: t('PoEPage.tabs.devices'),
            content: (
              <div className="space-y-4">
          {switchesLoading ? (
            <div className="flex items-center justify-center p-8">
              <RefreshCw className="h-8 w-8 animate-spin text-muted-foreground" />
            </div>
          ) : devices.length === 0 && isErrorSwitches ? (
            <ErrorState error={switchesError} onRetry={() => void refetchSwitches()} variant="card" />
          ) : devices.length === 0 ? (
            <EmptyState
              icon={Power}
              title={t('PoEPage.devices.empty.title')}
              description={t('PoEPage.devices.empty.description')}
              variant="card"
            />
          ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {devices.map((device) => (
              <Card
                key={device.device_id}
                className={`cursor-pointer transition-colors hover:bg-muted/50 ${PRESSABLE_FOCUS} ${
                  device.near_budget ? 'border-warning' : ''
                } ${device.over_budget ? 'border-destructive' : ''}`}
                onClick={() => {
                  setSelectedDevice(device.device_id);
                  navigate('/poe/ports', { replace: true });
                }}
                {...pressable(() => {
                  setSelectedDevice(device.device_id);
                  navigate('/poe/ports', { replace: true });
                })}
              >
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between gap-2">
                    <CardTitle className="min-w-0 break-words text-lg">{device.device_name}</CardTitle>
                    {device.model && <Badge variant="outline" className="shrink-0">{device.model}</Badge>}
                  </div>
                  <CardDescription>
                    {t('PoEPage.devices.card.portsSummary', {
                      count: device.total_poe_ports,
                      active: device.active_poe_ports,
                    })}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    {/* Power Usage */}
                    <div>
                      <div className="flex items-center justify-between text-sm mb-1">
                        <span>{t('PoEPage.devices.card.powerUsage')}</span>
                        <span className="font-medium">
                          {watts(device.power_used)} / {device.power_budget == null ? '-' : `${device.power_budget} W`}
                        </span>
                      </div>
                      {device.power_percentage != null && (
                      <Progress
                        value={device.power_percentage}
                        className={`h-3 ${
                          device.power_percentage > 90 ? '[&>div]:bg-destructive' :
                          device.power_percentage > 80 ? '[&>div]:bg-warning' :
                          '[&>div]:bg-success'
                        }`}
                      />
                      )}
                    </div>

                    {/* Port Stats: a long label ("Deshabilitados") takes the room it needs */}
                    <div className="grid grid-cols-2 md:flex md:flex-wrap md:[&>*]:flex-1 gap-2 text-center">
                      <div className="bg-muted rounded-md p-2">
                        <div className="text-lg font-bold text-success">{device.active_poe_ports}</div>
                        <div className="text-xs text-muted-foreground">{t('PoEPage.devices.card.active')}</div>
                      </div>
                      <div className="bg-muted rounded-md p-2">
                        <div className="text-lg font-bold text-muted-foreground">{device.disabled_poe_ports}</div>
                        <div className="text-xs text-muted-foreground">{t('PoEPage.devices.card.disabled')}</div>
                      </div>
                      <div className="bg-muted rounded-md p-2">
                        <div className="text-lg font-bold text-warning">
                          {device.total_poe_ports - device.active_poe_ports - device.disabled_poe_ports - device.fault_poe_ports}
                        </div>
                        <div className="text-xs text-muted-foreground">{t('PoEPage.devices.card.idle')}</div>
                      </div>
                      <div className="bg-muted rounded-md p-2">
                        <div className={`text-lg font-bold ${device.fault_poe_ports > 0 ? 'text-destructive' : 'text-muted-foreground'}`}>
                          {device.fault_poe_ports}
                        </div>
                        <div className="text-xs text-muted-foreground">{t('PoEPage.devices.card.fault')}</div>
                      </div>
                    </div>

                    {/* Warnings */}
                    {(device.near_budget || device.over_budget) && device.power_percentage != null && (
                      <div className="flex items-center gap-2 text-sm text-warning bg-warning/10 rounded-md p-2">
                        <AlertTriangle className="h-4 w-4" />
                        {t('PoEPage.devices.card.budgetWarning', {
                          percent: formatDecimal(device.power_percentage, 1),
                        })}
                      </div>
                    )}
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
          )}
              </div>
            ),
          },
          {
            value: 'ports',
            label: t('PoEPage.tabs.ports'),
            content: (
              <div className="space-y-4">
          {/* Toolbar */}
          <div className="flex flex-col sm:flex-row gap-4 items-start sm:items-center justify-between">
            <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto sm:flex-nowrap">
              <SearchBar
                value={searchQuery}
                resultCount={filteredPorts.length}
                onChange={setSearchQuery}
                placeholder={t('PoEPage.ports.searchPlaceholder')}
              />
              <Select
                value={selectedDevice || 'all'}
                onValueChange={(v) => setSelectedDevice(v === 'all' ? null : v)}
              >
                <SelectTrigger aria-label={t('common:filterLabels.device')} className="w-full sm:w-auto sm:min-w-[192px] sm:max-w-[280px]">
                  <SelectValue placeholder={t('PoEPage.ports.allDevicesPlaceholder')} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t('PoEPage.ports.allDevices')}</SelectItem>
                  {devices.map((device) => (
                    <SelectItem key={device.device_id} value={device.device_id}>
                      {device.device_name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="flex items-center gap-2">
              {bulkSelectMode && shownSelection.length > 0 && showPoeControls && (
                <>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={!mayWrite}
                    onClick={() => handleBulkToggle(true)}
                  >
                    <ToggleRight className="mr-2 h-4 w-4" />
                    {t('PoEPage.ports.bulk.enable', { count: shownSelection.length })}
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={!mayWrite}
                    onClick={() => handleBulkToggle(false)}
                  >
                    <ToggleLeft className="mr-2 h-4 w-4" />
                    {t('PoEPage.ports.bulk.disable', { count: shownSelection.length })}
                  </Button>
                </>
              )}
              {showPoeControls && (
                <Button
                  variant={bulkSelectMode ? 'secondary' : 'outline'}
                  size="sm"
                  disabled={!mayWrite}
                  onClick={() => {
                    setBulkSelectMode(!bulkSelectMode);
                    setSelectedPorts([]);
                  }}
                >
                  {bulkSelectMode ? t('PoEPage.ports.bulk.cancel') : t('PoEPage.ports.bulk.select')}
                </Button>
              )}
            </div>
          </div>

          {/* Ports Table */}
          <Card>
            {/* Beside the table, not in it: the table is wider than a phone, and its middle is off the screen. */}
            {filteredPorts.length === 0 && !portsLoading ? (
              isErrorPorts
                ? <ErrorState error={portsError} onRetry={() => void refetchPorts()} />
                : <DefaultEmptyState searchQuery={searchQuery} itemName={t('PoEPage.ports.itemName')} />
            ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  {bulkSelectMode && <TableHead className="w-12" />}
                  <TableHead>{t('PoEPage.ports.table.port')}</TableHead>
                  <TableHead>{t('PoEPage.ports.table.device')}</TableHead>
                  <TableHead>{t('PoEPage.ports.table.status')}</TableHead>
                  <TableHead>{t('PoEPage.ports.table.mode')}</TableHead>
                  <TableHead>{t('PoEPage.ports.table.power')}</TableHead>
                  <TableHead>{t('PoEPage.ports.table.connectedDevice')}</TableHead>
                  <TableHead className="text-right">{t('PoEPage.ports.table.actions')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredPorts.length === 0 && portsLoading && (
                  <TableRow>
                    <TableCell colSpan={bulkSelectMode ? 8 : 7} aria-busy="true">
                      <Skeleton className="h-8 w-full" />
                    </TableCell>
                  </TableRow>
                )}
                {filteredPorts.map((port) => (
                  <TableRow key={port.port_id}>
                    {bulkSelectMode && (
                      <TableCell>
                        <Checkbox
                          aria-label={t('PoEPage.ports.bulk.selectPort', { port: port.port_name, device: port.device_name })}
                          checked={selectedPorts.includes(port.port_id)}
                          onCheckedChange={(on) => setSelectedPorts(on === true
                            ? [...selectedPorts, port.port_id]
                            : selectedPorts.filter((id) => id !== port.port_id))}
                        />
                      </TableCell>
                    )}
                    <TableCell className="font-medium">{port.port_name}</TableCell>
                    <TableCell className="text-muted-foreground">{port.device_name}</TableCell>
                    <TableCell>
                      <div className="flex items-center gap-2">
                        <div className={`h-2 w-2 rounded-full ${getStatusColor(port.poe_status)}`} />
                        <span className="break-keep">
                          {t(`PoEPage.ports.statuses.${port.poe_status}`, { defaultValue: humanizeValue(String(port.poe_status)) })}
                        </span>
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline">{getModeLabel(t, port.poe_mode)}</Badge>
                    </TableCell>
                    <TableCell>
                      {port.poe_status === 'delivering' ? (
                        <TooltipProvider>
                          <Tooltip>
                            <TooltipTrigger asChild>
                              <div tabIndex={0} className="flex items-center gap-2 whitespace-nowrap">
                                <Zap className="h-4 w-4 text-warning" />
                                <span>{watts(port.power_draw)}</span>
                                {port.power_limit != null && (
                                  <span className="text-muted-foreground">
                                    / {port.power_limit} W
                                  </span>
                                )}
                              </div>
                            </TooltipTrigger>
                            <TooltipContent>
                              {port.power_class != null && <p>{t('PoEPage.ports.tooltip.class', { value: port.power_class })}</p>}
                              {port.voltage != null && <p>{t('PoEPage.ports.tooltip.voltage', { value: port.voltage })}</p>}
                              {port.power_class == null && port.voltage == null && <p>{t('PoEPage.portDialog.notReported')}</p>}
                            </TooltipContent>
                          </Tooltip>
                        </TooltipProvider>
                      ) : (
                        <span className="text-muted-foreground">-</span>
                      )}
                    </TableCell>
                    <TableCell>
                      {port.pd_type ? (
                        <Badge variant="secondary">
                          {getPdTypeLabel(t, port.pd_type)}
                        </Badge>
                      ) : (
                        <span className="text-muted-foreground">-</span>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      {showPoeControls ? (
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <Button aria-label={t('PoEPage.ports.menuFor', { name: `${port.port_name} ${port.device_name}` })} variant="ghost" size="icon">
                              <MoreVertical className="h-4 w-4" />
                            </Button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end">
                            <DropdownMenuItem disabled={!mayWrite} onClick={() => handlePortEdit(port)}>
                              <Settings className="mr-2 h-4 w-4" />
                              {t('PoEPage.ports.menu.configure')}
                            </DropdownMenuItem>
                            <DropdownMenuItem disabled={!mayWrite} onClick={() => handlePortReset(port.port_id)}>
                              <RefreshCw className="mr-2 h-4 w-4" />
                              {t('PoEPage.ports.menu.powerCycle')}
                            </DropdownMenuItem>
                            <DropdownMenuSeparator />
                            <DropdownMenuItem disabled={!mayWrite} onClick={() => handlePortPoeToggle(port)}>
                              {port.poe_enabled ? (
                                <>
                                  <ToggleLeft className="mr-2 h-4 w-4" />
                                  {t('PoEPage.ports.menu.disablePoe')}
                                </>
                              ) : (
                                <>
                                  <ToggleRight className="mr-2 h-4 w-4" />
                                  {t('PoEPage.ports.menu.enablePoe')}
                                </>
                              )}
                            </DropdownMenuItem>
                          </DropdownMenuContent>
                        </DropdownMenu>
                      ) : (
                        /* PoE controls hidden - show info icon with reason */
                        <TooltipProvider>
                          <Tooltip>
                            <TooltipTrigger asChild>
                              <Button aria-label={poeDisabledReason || t('PoEPage.ports.notSupported')} variant="ghost" size="icon" disabled>
                                <Info className="h-4 w-4 text-muted-foreground" />
                              </Button>
                            </TooltipTrigger>
                            <TooltipContent>
                              <p>{poeDisabledReason || t('PoEPage.ports.notSupported')}</p>
                            </TooltipContent>
                          </Tooltip>
                        </TooltipProvider>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            )}
          </Card>
              </div>
            ),
          },
          {
            value: 'schedules',
            label: t('PoEPage.tabs.schedules'),
            content: (
              <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-end gap-3">
            {mayWrite && !maySchedule && (
              <p className="mr-auto text-sm text-muted-foreground">{t('PoEPage.schedules.adminsOnly')}</p>
            )}
            <Button onClick={handleScheduleOpenCreate} disabled={!maySchedule || !showPoeControls}>
              <Plus className="mr-2 h-4 w-4" />
              {t('PoEPage.schedules.create')}
            </Button>
          </div>

          {schedulesLoading ? (
            <div className="flex items-center justify-center p-8">
              <RefreshCw className="h-8 w-8 animate-spin text-muted-foreground" />
            </div>
          ) : (
          <div className="grid gap-4">
            {poeSchedulesList.map((schedule) => (
              <Card key={schedule.id}>
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-3">
                      <Switch
                        aria-label={t('common:enableNamed', { name: schedule.name })}
                        checked={schedule.enabled}
                        disabled={!maySchedule || !showPoeControls}
                        onCheckedChange={(checked) => handleScheduleToggle(schedule, checked)}
                      />
                      <div>
                        <CardTitle className="text-lg">{schedule.name}</CardTitle>
                      </div>
                    </div>
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button aria-label={t('PoEPage.schedules.menuFor', { name: schedule.name })} variant="ghost" size="icon" disabled={!showPoeControls}>
                          <MoreVertical className="h-4 w-4" />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end">
                        <DropdownMenuItem
                          disabled={!maySchedule || !showPoeControls}
                          onClick={() => handleScheduleOpenEdit(schedule)}
                        >
                          <Edit className="mr-2 h-4 w-4" />
                          {t('PoEPage.schedules.menu.edit')}
                        </DropdownMenuItem>
                        <DropdownMenuItem
                          className="text-destructive"
                          disabled={!maySchedule || !showPoeControls}
                          onClick={() => handleScheduleDelete(schedule)}
                        >
                          <Trash2 className="mr-2 h-4 w-4" />
                          {t('PoEPage.schedules.menu.delete')}
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                    <div>
                      <span className="text-muted-foreground">{t('PoEPage.schedules.card.action')}</span>
                      <div className="font-medium">
                        {t('PoEPage.schedules.card.actionValue', {
                          action: t('PoEPage.schedules.actions.disable'),
                        })}
                      </div>
                    </div>
                    <div>
                      <span className="text-muted-foreground">{t('PoEPage.schedules.card.time')}</span>
                      <div className="font-medium">{schedule.power_off_time} - {schedule.power_on_time} ({schedule.timezone || 'UTC'})</div>
                    </div>
                    <div>
                      <span className="text-muted-foreground">{t('PoEPage.schedules.card.days')}</span>
                      <div className="font-medium">
                        {(schedule.days_of_week ?? []).map(d => [
                          t('PoEPage.schedules.dayNames.mon'),
                          t('PoEPage.schedules.dayNames.tue'),
                          t('PoEPage.schedules.dayNames.wed'),
                          t('PoEPage.schedules.dayNames.thu'),
                          t('PoEPage.schedules.dayNames.fri'),
                          t('PoEPage.schedules.dayNames.sat'),
                          t('PoEPage.schedules.dayNames.sun'),
                        ][d]).join(', ')}
                      </div>
                    </div>
                    <div>
                      <span className="text-muted-foreground">{t('PoEPage.schedules.card.affects')}</span>
                      <div className="font-medium">{t('PoEPage.schedules.card.affectsValue', { count: (schedule.port_numbers ?? []).length })}</div>
                    </div>
                  </div>
                  {schedule.last_action_at && (
                    <div className="mt-3 flex items-center gap-2 text-sm text-muted-foreground">
                      <Clock className="h-4 w-4" />
                      {t('PoEPage.schedules.card.lastRun', {
                        time: formatDateTime(new Date(schedule.last_action_at)),
                      })}
                    </div>
                  )}
                </CardContent>
              </Card>
            ))}

            {poeSchedulesList.length === 0 && isErrorSchedules && (
              <ErrorState error={schedulesError} onRetry={() => void refetchSchedules()} variant="card" />
            )}
            {poeSchedulesList.length === 0 && !isErrorSchedules && (
              <Card>
                <EmptyState
                  icon={Calendar}
                  title={t('PoEPage.schedules.empty.title')}
                  description={
                    showPoeControls
                      ? t('PoEPage.schedules.empty.description')
                      : poeDisabledReason || t('PoEPage.schedules.empty.notSupported')
                  }
                  action={
                    maySchedule && showPoeControls
                      ? {
                          label: t('PoEPage.schedules.create'),
                          icon: Plus,
                          onClick: handleScheduleOpenCreate,
                        }
                      : undefined
                  }
                />
              </Card>
            )}
          </div>
          )}
              </div>
            ),
          },
        ] satisfies PageTab[]}
      />

      {/* Port Configuration Dialog */}
      <Dialog open={portDialogOpen} onOpenChange={setPortDialogOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>{t('PoEPage.portDialog.title', { name: selectedPort?.port_name })}</DialogTitle>
            <DialogDescription>
              {t('PoEPage.portDialog.description')}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <Label>{t('PoEPage.portDialog.poeEnabled')}</Label>
              <Switch aria-label={t('PoEPage.portDialog.poeEnabled')}
                checked={portForm.poe_enabled}
                onCheckedChange={(checked) => setPortForm({ poe_enabled: checked })}
              />
            </div>

            <PortFacts
              hint={t('PoEPage.portDialog.shownOnly')}
              facts={[[
                t('PoEPage.portDialog.powerLimit'),
                selectedPort?.power_limit != null ? `${selectedPort.power_limit} W` : t('PoEPage.portDialog.notReported'),
              ]]}
            />
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setPortDialogOpen(false)}>
              {t('PoEPage.common.cancel')}
            </Button>
            <Button onClick={handlePortSave} disabled={Object.keys(portChanges).length === 0}>{t('PoEPage.portDialog.save')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Schedule Dialog */}
      <Dialog
        open={scheduleDialogOpen}
        onOpenChange={(open) => {
          setScheduleDialogOpen(open);
          if (!open) resetScheduleForm();
        }}
      >
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{editingScheduleId ? t('PoEPage.scheduleDialog.editTitle') : t('PoEPage.scheduleDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('PoEPage.scheduleDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); handleScheduleSave(); }}>

          <div className="space-y-4">
            <div className="space-y-2">
              <Label>{t('PoEPage.scheduleDialog.name')}</Label>
              <Input aria-label={t('PoEPage.scheduleDialog.name')}
                value={scheduleForm.name}
                onChange={(e) => setScheduleForm({ ...scheduleForm, name: e.target.value })}
                placeholder={t('PoEPage.scheduleDialog.namePlaceholder')}
              />
            </div>

            <div className="space-y-2">
              <Label>{t('PoEPage.scheduleDialog.device')}</Label>
              <Select
                value={scheduleForm.device_id || undefined}
                onValueChange={(v) =>
                  setScheduleForm({ ...scheduleForm, device_id: v, port_numbers: [] })
                }
              >
                <SelectTrigger aria-label={t('PoEPage.scheduleDialog.device')}>
                  <SelectValue placeholder={t('PoEPage.scheduleDialog.devicePlaceholder')} />
                </SelectTrigger>
                <SelectContent>
                  {devices.map((device) => (
                    <SelectItem key={device.device_id} value={device.device_id}>
                      {device.device_name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-2">
              <Label>{t('PoEPage.scheduleDialog.ports')}</Label>
              {!scheduleForm.device_id ? (
                <p className="text-sm text-muted-foreground">
                  {t('PoEPage.scheduleDialog.portsSelectDeviceFirst')}
                </p>
              ) : scheduleDevicePortsLoading ? (
                <div className="flex items-center gap-2 text-sm text-muted-foreground">
                  <RefreshCw className="h-4 w-4 animate-spin" />
                  {t('PoEPage.scheduleDialog.portsLoading')}
                </div>
              ) : schedulePortsQuery.isError && !scheduleDevicePorts ? (
                <FailedRead read={schedulePortsQuery} />
              ) : (scheduleDevicePorts ?? []).length === 0 ? (
                <p className="text-sm text-muted-foreground">
                  {t('PoEPage.scheduleDialog.portsEmpty')}
                </p>
              ) : (
                <div className="flex flex-wrap gap-1 rounded-md border p-2 max-h-40 overflow-y-auto">
                  {(scheduleDevicePorts ?? []).map((port) => {
                    const selected = scheduleForm.port_numbers.includes(port.port_index);
                    return (
                      <Button
                        aria-pressed={selected}
                        key={port.port_id}
                        type="button"
                        variant={selected ? 'default' : 'outline'}
                        size="sm"
                        className="h-8"
                        onClick={() => {
                          const next = selected
                            ? scheduleForm.port_numbers.filter((n) => n !== port.port_index)
                            : [...scheduleForm.port_numbers, port.port_index];
                          setScheduleForm({ ...scheduleForm, port_numbers: next });
                        }}
                      >
                        {port.port_name}
                      </Button>
                    );
                  })}
                </div>
              )}
              {scheduleForm.device_id && scheduleForm.port_numbers.length === 0 && (
                <p className="text-xs text-muted-foreground">
                  {t('PoEPage.scheduleDialog.portsRequired')}
                </p>
              )}
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label>{t('PoEPage.scheduleDialog.startTime')}</Label>
                <Input aria-label={t('PoEPage.scheduleDialog.startTime')}
                  type="time"
                  value={scheduleForm.start_time}
                  onChange={(e) => setScheduleForm({ ...scheduleForm, start_time: e.target.value })}
                />
              </div>
              <div className="space-y-2">
                <Label>{t('PoEPage.scheduleDialog.endTime')}</Label>
                <Input aria-label={t('PoEPage.scheduleDialog.endTime')}
                  type="time"
                  value={scheduleForm.end_time}
                  onChange={(e) => setScheduleForm({ ...scheduleForm, end_time: e.target.value })}
                />
              </div>
              <p className="col-span-2 text-xs text-muted-foreground">
                {t('PoEPage.scheduleDialog.timezoneNote', { zone: scheduleForm.timezone })}
              </p>
            </div>

            <div className="space-y-2">
              <Label>{t('PoEPage.scheduleDialog.days')}</Label>
              <div className="flex gap-1">
                {[
                  t('PoEPage.scheduleDialog.dayInitials.mon'),
                  t('PoEPage.scheduleDialog.dayInitials.tue'),
                  t('PoEPage.scheduleDialog.dayInitials.wed'),
                  t('PoEPage.scheduleDialog.dayInitials.thu'),
                  t('PoEPage.scheduleDialog.dayInitials.fri'),
                  t('PoEPage.scheduleDialog.dayInitials.sat'),
                  t('PoEPage.scheduleDialog.dayInitials.sun'),
                ].map((day, i) => (
                  <Button type="button"
                    aria-pressed={scheduleForm.days_of_week.includes(i)}
                    key={i}
                    variant={scheduleForm.days_of_week.includes(i) ? 'default' : 'outline'}
                    size="sm"
                    className="w-9"
                    onClick={() => {
                      const days = scheduleForm.days_of_week.includes(i)
                        ? scheduleForm.days_of_week.filter(d => d !== i)
                        : [...scheduleForm.days_of_week, i];
                      setScheduleForm({ ...scheduleForm, days_of_week: days });
                    }}
                  >
                    {day}
                  </Button>
                ))}
              </div>
            </div>
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setScheduleDialogOpen(false)}>
              {t('PoEPage.common.cancel')}
            </Button>
            <Button
              type="submit"
              disabled={
                scheduleSaving ||
                !scheduleForm.name.trim() ||
                !scheduleForm.device_id ||
                scheduleForm.port_numbers.length === 0
              }
            >
              {editingScheduleId ? t('PoEPage.portDialog.save') : t('PoEPage.schedules.create')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
      </div>
  );
}
