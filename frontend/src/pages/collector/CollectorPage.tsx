// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Collector Overview Page
 *
 * Service status cards for SNMP trap, Syslog, and NetFlow receivers.
 * Live event stream (last 50 logs), stats charts, and configuration panel.
 */

import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { humanizeValue } from '@/lib/statusText';
import { isValid } from 'date-fns';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Radio,
  RefreshCw,
  Settings,
  Wifi,
  WifiOff,
  Activity,
  ScrollText,
  BarChart3,
  AlertTriangle,
} from 'lucide-react';

import { api } from '@/lib/api';
import { PageHeader } from '@/components/layout';
import { CapabilityMaturityBadge } from '@/components/ui/capability-maturity-badge';
import { SeverityBadge } from './severity';
import { useToast } from '@/hooks/use-toast';
import { useAuthStore } from '@/stores/authStore';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { Textarea } from '@/components/ui/textarea';
import { Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { formatLocale, formatDateTime } from '@/lib/formatLocale';
import { getApiErrorMessage } from '@/lib/api/errors';
import { splitList } from '@/lib/listText';


// ─────────────────────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────────────────────

interface ServiceStatus {
  running: boolean;
  port: number | null;
  /** Packets from an address that is not on the allowed list, since the receiver started. */
  rejected?: number;
  /** SNMP traps from an allowed address whose community is not the stored one. */
  rejected_community?: number;
  /** From an allowed address, but not stored: no device has it, devices of several sites do, or too many came at once. */
  dropped_unknown_source?: number;
  dropped_ambiguous_source?: number;
  dropped_overload?: number;
}

interface CollectorStatus {
  services: {
    snmp_trap: ServiceStatus;
    syslog: ServiceStatus;
    netflow: ServiceStatus;
  };
}

interface CollectorConfig {
  snmp_enabled: boolean;
  snmp_port: number;
  /** "***" when one is stored, "" when none is; older servers send the community itself. */
  snmp_community: string;
  snmp_community_set?: boolean;
  syslog_enabled: boolean;
  syslog_port: number;
  netflow_enabled: boolean;
  netflow_port: number;
  log_retention_days: number;
  flow_retention_days: number;
  allowed_source_ips: string[];
}

interface LogEntry {
  id: string;
  source_type: string;
  source_ip: string;
  severity: string | null;
  hostname: string | null;
  app_name: string | null;
  message: string;
  enterprise_oid: string | null;
  trap_type: string | null;
  timestamp: string;
}

interface LogStats {
  total: number;
  hours: number;
  by_severity: { severity: string; count: number }[];
  by_source_type: { source_type: string; count: number }[];
  top_sources: { source_ip: string; count: number }[];
}

// ─────────────────────────────────────────────────────────────────────────────
// Service status card
// ─────────────────────────────────────────────────────────────────────────────

function ServiceCard({
  title,
  icon: Icon,
  serviceKey: _serviceKey,
  status,
  config,
  portField,
  enabledField,
  onToggle,
  saving,
}: {
  title: string;
  icon: React.ElementType;
  serviceKey: keyof CollectorStatus['services'];
  status: ServiceStatus | undefined;
  config: CollectorConfig | undefined;
  portField: keyof CollectorConfig;
  enabledField: keyof CollectorConfig;
  onToggle: (field: keyof CollectorConfig, value: boolean) => void;
  saving: boolean;
}) {
  const { t } = useTranslation('collector');
  const isRunning = status?.running ?? false;
  const rejected = status?.rejected ?? 0;
  const wrongCommunity = status?.rejected_community ?? 0;
  const dropped = ([
    ['droppedUnknown', status?.dropped_unknown_source],
    ['droppedAmbiguous', status?.dropped_ambiguous_source],
    ['droppedOverload', status?.dropped_overload],
  ] as const).filter(([, count]) => (count ?? 0) > 0);
  const isEnabled = config ? Boolean(config[enabledField]) : false;
  const port = status?.port ?? (config ? Number(config[portField]) : null);

  return (
    <Card>
      <CardHeader className="pb-2">
        <div className="flex items-center justify-between">
          <CardTitle className="flex items-center gap-2 text-sm font-medium">
            <Icon className="h-4 w-4 text-primary" />
            {title}
          </CardTitle>
          {config && (
            <Switch aria-label={title}
              checked={isEnabled}
              onCheckedChange={(v) => onToggle(enabledField, v)}
              disabled={saving}
            />
          )}
        </div>
      </CardHeader>
      <CardContent className="space-y-2">
        <div className="flex items-center gap-2">
          {isRunning ? (
            <Wifi className="h-4 w-4 text-success" />
          ) : (
            <WifiOff className="h-4 w-4 text-muted-foreground" />
          )}
          <span className={`text-sm font-medium ${isRunning ? 'text-foreground' : 'text-muted-foreground'}`}>
            {!status
              ? t('CollectorPage.status.unknown')
              : isRunning
                ? t('CollectorPage.status.running')
                : isEnabled
                  ? t('CollectorPage.status.notListening')
                  : t('CollectorPage.status.stopped')}
          </span>
          {port && (
            <Badge variant="outline" className="ml-auto text-xs">
              :{port}/UDP
            </Badge>
          )}
        </div>
        {rejected > 0 && (
          <p className="text-xs text-warning">
            {t('CollectorPage.status.refused', { count: rejected, n: rejected.toLocaleString(formatLocale()) })}
          </p>
        )}
        {wrongCommunity > 0 && (
          <p className="text-xs text-warning">
            {t('CollectorPage.status.refusedCommunity', { count: wrongCommunity, n: wrongCommunity.toLocaleString(formatLocale()) })}
          </p>
        )}
        {dropped.map(([key, count]) => (
          <p key={key} className="text-xs text-warning">
            {t(`CollectorPage.status.${key}`, { count, n: count?.toLocaleString(formatLocale()) })}
          </p>
        ))}
      </CardContent>
    </Card>
  );
}


// ─────────────────────────────────────────────────────────────────────────────
// Main page
// ─────────────────────────────────────────────────────────────────────────────

export default function CollectorPage() {
  const { t } = useTranslation('collector');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [showConfig, setShowConfig] = useState(false);
  const [configDraft, setConfigDraft] = useState<Partial<CollectorConfig>>({});
  // The allowed sources as typed; parsed on save. A list parsed on every key would drop the line break just typed.
  const [allowedText, setAllowedText] = useState<string | null>(null);
  // Status and settings both need this right. Asked without it, the refusal read as "stopped" and "switched off".
  const canConfigure = useAuthStore((s) => s.hasPermission('collector.config'));

  const { data: statusData, isLoading: statusLoading, isError: statusError, refetch: refetchStatus } = useQuery<CollectorStatus>({
    // Collector is org-scoped (no per-site dimension), site selector must not refetch.
    queryKey: ['collector-status'],
    queryFn: () => api.get('/collector/status').then((r) => r.data),
    refetchInterval: 10_000,
    enabled: canConfigure,
  });

  const { data: config, isLoading: configLoading, isError: configError, refetch: refetchConfig } = useQuery<CollectorConfig>({
    queryKey: ['collector-config'],
    queryFn: () => api.get('/collector/config').then((r) => r.data),
    enabled: canConfigure,
  });

  const { data: recentLogs, refetch: refetchLogs, isLoading: logsInitialLoading, isFetching: logsLoading, isError: logsError, error: logsErrorObj } = useQuery<{
    logs: LogEntry[];
    total: number;
  }>({
    queryKey: ['collector-recent-logs'],
    queryFn: () =>
      api
        .get('/collector/logs', { params: { size: 50, page: 1 } })
        .then((r) => r.data),
    refetchInterval: 5_000,
  });

  const { data: statsData, isLoading: statsLoading, isError: statsError, refetch: refetchStats } = useQuery<LogStats>({
    queryKey: ['collector-stats'],
    queryFn: () =>
      api.get('/collector/logs/stats', { params: { hours: 24 } }).then((r) => r.data),
    refetchInterval: 30_000,
  });

  const updateConfig = useMutation({
    mutationFn: (data: Partial<CollectorConfig>) =>
      api.put('/collector/config', data).then((r) => r.data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['collector-config'] });
      queryClient.invalidateQueries({ queryKey: ['collector-status'] });
      toast({ title: t('CollectorPage.toast.saved') });
    },
    onError: (err: Error) => {
      toast({ title: t('CollectorPage.toast.operationFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const handleToggle = (field: keyof CollectorConfig, value: boolean) => {
    updateConfig.mutate({ [field]: value });
  };

  // Closing drops what was typed: it used to stay, unseen, and went out with the next save.
  const closeConfig = () => {
    setConfigDraft({});
    setAllowedText(null);
    setShowConfig(false);
  };

  const hasChanges = Object.keys(configDraft).length > 0 || allowedText !== null;
  const handleSaveConfig = () => {
    if (!hasChanges) return;
    const changes: Partial<CollectorConfig> = { ...configDraft };
    if (allowedText !== null) {
      // One address or range per line, or separated by commas.
      changes.allowed_source_ips = splitList(allowedText);
    }
    updateConfig.mutate(changes, { onSuccess: closeConfig });
  };

  const hasQueryError = statusError || configError || logsError || statsError;
  const services = statusData?.services;
  const servicesLoading = statusLoading || configLoading;
  const communitySet = config?.snmp_community_set ?? Boolean(config?.snmp_community);
  // An empty list refuses every device, so a receiver that is on collects nothing.
  const nothingAllowed = !!config && (config.allowed_source_ips ?? []).length === 0
    && (config.snmp_enabled || config.syslog_enabled || config.netflow_enabled);

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        icon={Radio}
        title={t('CollectorPage.header.title')}
        titleBadge={<CapabilityMaturityBadge capabilityId="collector" />}
        subtitle={t('CollectorPage.header.subtitle')}
        actions={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                void refetchLogs();
                void refetchStats();
                if (canConfigure) { void refetchStatus(); void refetchConfig(); }
              }}
              busy={logsLoading}
            >
              <RefreshCw className={`mr-2 h-4 w-4 ${logsLoading ? 'animate-spin' : ''}`} />
              {t('CollectorPage.actions.refresh')}
            </Button>
            {canConfigure && (
              <Button
                variant="outline"
                size="sm"
                onClick={() => (showConfig ? closeConfig() : setShowConfig(true))}
                disabled={!config}
              >
                <Settings className="mr-2 h-4 w-4" />
                {t('CollectorPage.actions.configure')}
              </Button>
            )}
          </>
        }
      />

      {hasQueryError && (
        <Card role="alert" className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('CollectorPage.errors.partialLoad')}</span>
          </CardContent>
        </Card>
      )}

      {nothingAllowed && (
        <Card className="border-warning/50 bg-warning/5">
          <CardContent noOffset className="p-4 flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-warning" />
            <span className="text-sm">{t('CollectorPage.errors.nothingAllowed')}</span>
          </CardContent>
        </Card>
      )}

      {/* Service status cards */}
      {!canConfigure ? (
        <p className="text-sm text-muted-foreground">{t('CollectorPage.errors.noPermission')}</p>
      ) : servicesLoading ? (
        <div className="grid gap-4 md:grid-cols-3">
          {Array.from({ length: 3 }).map((_, i) => (
            <Card key={i}>
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <Skeleton className="h-4 w-40" />
                  <Skeleton className="h-5 w-9 rounded-full" />
                </div>
              </CardHeader>
              <CardContent className="space-y-2">
                <Skeleton className="h-4 w-24" />
              </CardContent>
            </Card>
          ))}
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-3">
          <ServiceCard
            title={t('CollectorPage.services.snmpTrap')}
            icon={Activity}
            serviceKey="snmp_trap"
            status={services?.snmp_trap}
            config={config}
            portField="snmp_port"
            enabledField="snmp_enabled"
            onToggle={handleToggle}
            saving={updateConfig.isPending}
          />
          <ServiceCard
            title={t('CollectorPage.services.syslog')}
            icon={ScrollText}
            serviceKey="syslog"
            status={services?.syslog}
            config={config}
            portField="syslog_port"
            enabledField="syslog_enabled"
            onToggle={handleToggle}
            saving={updateConfig.isPending}
          />
          <ServiceCard
            title={t('CollectorPage.services.netflow')}
            icon={BarChart3}
            serviceKey="netflow"
            status={services?.netflow}
            config={config}
            portField="netflow_port"
            enabledField="netflow_enabled"
            onToggle={handleToggle}
            saving={updateConfig.isPending}
          />
          <p className="text-xs text-muted-foreground md:col-span-3">{t('CollectorPage.services.hint')}</p>
        </div>
      )}

      {/* Config panel */}
      {showConfig && config && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t('CollectorPage.config.title')}</CardTitle>
            <CardDescription>{t('CollectorPage.config.description')}</CardDescription>
          </CardHeader>
          <CardContent>
            {/* A form, so a number out of range stops the save and keeps its text and message. */}
            <form noValidate onSubmit={(e) => { e.preventDefault(); handleSaveConfig(); }}>
            <div className="grid gap-4 md:grid-cols-3">
              <div className="space-y-3">
                <p className="text-sm font-medium">{t('CollectorPage.config.snmpTrap')}</p>
                <div className="space-y-1">
                  <Label className="text-xs">{t('CollectorPage.config.port')}</Label>
                  <IntegerInput aria-label={t('CollectorPage.config.portOf', { name: t('CollectorPage.config.snmpTrap') })} min={1} max={65535}
                    value={configDraft.snmp_port ?? config.snmp_port}
                    onValueChange={(n) =>
                      setConfigDraft((d) => ({ ...d, snmp_port: n }))
                    }
                  />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">{t('CollectorPage.config.community')}</Label>
                  <Input aria-label={t('CollectorPage.config.community')}
                    type="password"
                    autoComplete="new-password"
                    placeholder={t(`CollectorPage.config.${communitySet ? 'communityStored' : 'communityNone'}`)}
                    value={configDraft.snmp_community ?? ''}
                    onChange={(e) => {
                      const value = e.target.value;
                      setConfigDraft(({ snmp_community: _old, ...d }) => (value ? { ...d, snmp_community: value } : d));
                    }}
                  />
                  <p className="text-xs text-muted-foreground">
                    {t(`CollectorPage.config.${communitySet ? 'communityHelp' : 'communityNoneHelp'}`)}
                  </p>
                </div>
              </div>
              <div className="space-y-3">
                <p className="text-sm font-medium">{t('CollectorPage.config.syslog')}</p>
                <div className="space-y-1">
                  <Label className="text-xs">{t('CollectorPage.config.port')}</Label>
                  <IntegerInput aria-label={t('CollectorPage.config.portOf', { name: t('CollectorPage.config.syslog') })} min={1} max={65535}
                    value={configDraft.syslog_port ?? config.syslog_port}
                    onValueChange={(n) =>
                      setConfigDraft((d) => ({ ...d, syslog_port: n }))
                    }
                  />
                </div>
              </div>
              <div className="space-y-3">
                <p className="text-sm font-medium">{t('CollectorPage.config.netflow')}</p>
                <div className="space-y-1">
                  <Label className="text-xs">{t('CollectorPage.config.port')}</Label>
                  <IntegerInput aria-label={t('CollectorPage.config.portOf', { name: t('CollectorPage.config.netflow') })} min={1} max={65535}
                    value={configDraft.netflow_port ?? config.netflow_port}
                    onValueChange={(n) =>
                      setConfigDraft((d) => ({ ...d, netflow_port: n }))
                    }
                  />
                </div>
              </div>
            </div>
            <p className="mt-2 text-xs text-muted-foreground">{t('CollectorPage.config.portHelp')}</p>
            <div className="mt-4 grid gap-4 md:grid-cols-2">
              <div className="space-y-1">
                <Label className="text-xs">{t('CollectorPage.config.logRetention')}</Label>
                <IntegerInput aria-label={t('CollectorPage.config.logRetention')} min={1} max={3650}
                  value={configDraft.log_retention_days ?? config.log_retention_days}
                  onValueChange={(n) =>
                    setConfigDraft((d) => ({ ...d, log_retention_days: n }))
                  }
                />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">{t('CollectorPage.config.flowRetention')}</Label>
                <IntegerInput aria-label={t('CollectorPage.config.flowRetention')} min={1} max={3650}
                  value={configDraft.flow_retention_days ?? config.flow_retention_days}
                  onValueChange={(n) =>
                    setConfigDraft((d) => ({ ...d, flow_retention_days: n }))
                  }
                />
              </div>
            </div>
            <div className="mt-4 space-y-1">
              <Label className="text-xs">
                {t('CollectorPage.config.allowedSources')}
              </Label>
              <Textarea spellCheck={false} aria-label={t('CollectorPage.config.allowedSources')}
                rows={4}
                className="font-mono text-xs"
                placeholder={'10.0.0.0/8\n192.168.1.10'}
                value={allowedText ?? (config.allowed_source_ips ?? []).join('\n')}
                onChange={(e) => setAllowedText(e.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                {t('CollectorPage.config.allowedSourcesHelp')}
              </p>
            </div>
            <div className="mt-4 flex gap-2">
              <Button size="sm" type="submit" disabled={updateConfig.isPending || !hasChanges}>
                {t('CollectorPage.actions.saveConfiguration')}
              </Button>
              <Button size="sm" variant="ghost" onClick={closeConfig}>
                {t('CollectorPage.actions.close')}
              </Button>
            </div>
            </form>
          </CardContent>
        </Card>
      )}

      {/* Stats row */}
      {statsLoading && !statsData ? (
        <div className="grid gap-4 md:grid-cols-3">
          {Array.from({ length: 3 }).map((_, i) => (
            <Card key={i}>
              <CardHeader className="pb-2">
                <Skeleton className="h-4 w-28" />
              </CardHeader>
              <CardContent className="space-y-2">
                <Skeleton className="h-8 w-20" />
                <Skeleton className="h-3 w-full" />
                <Skeleton className="h-3 w-3/4" />
              </CardContent>
            </Card>
          ))}
        </div>
      ) : statsData ? (
        <div className="grid gap-4 md:grid-cols-3">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium text-muted-foreground">
                {t('CollectorPage.stats.events24h')}
              </CardTitle>
            </CardHeader>
            <CardContent>
              <p className="text-2xl font-bold">{(statsData.total ?? 0).toLocaleString(formatLocale())}</p>
              <div className="mt-2 space-y-1">
                {(statsData.by_source_type ?? []).map((s) => (
                  <div key={s.source_type} className="flex justify-between text-xs text-muted-foreground">
                    <span>{t(`CollectorPage.sourceTypes.${s.source_type}`, { defaultValue: humanizeValue(s.source_type) })}</span>
                    <span>{s.count.toLocaleString(formatLocale())}</span>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium text-muted-foreground">
                {t('CollectorPage.stats.bySeverity24h')}
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-1">
              {!statsData.by_severity?.length && <p className="text-xs text-muted-foreground">{t('CollectorPage.stats.none')}</p>}
              {/* Syslog has eight: cut at six, the rarest were missing, often the emergencies. */}
              {(statsData.by_severity ?? []).map((s) => (
                <div key={s.severity} className="flex items-center justify-between">
                  <SeverityBadge severity={s.severity} />
                  <span className="text-sm">{s.count.toLocaleString(formatLocale())}</span>
                </div>
              ))}
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium text-muted-foreground">
                {t('CollectorPage.stats.topSources24h')}
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-1">
              {!statsData.top_sources?.length && <p className="text-xs text-muted-foreground">{t('CollectorPage.stats.none')}</p>}
              {(statsData.top_sources ?? []).slice(0, 5).map((s) => (
                <div key={s.source_ip} className="flex justify-between text-xs">
                  <span className="font-mono">{s.source_ip}</span>
                  <span className="text-muted-foreground">{s.count.toLocaleString(formatLocale())}</span>
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
      ) : null}

      {/* Live event stream */}
      <Card>
        <CardHeader className="pb-2">
          <div className="flex items-center justify-between">
            <CardTitle className="text-base">{t('CollectorPage.stream.title')}</CardTitle>
            <Badge variant="secondary" className="text-xs">
              {t('CollectorPage.stream.autoRefresh')}
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="p-0">
          {logsInitialLoading ? (
            <div className="space-y-2 p-4">
              {Array.from({ length: 8 }).map((_, i) => (
                <div key={i} className="flex items-center gap-4">
                  <Skeleton className="h-4 w-28" />
                  <Skeleton className="h-4 w-16" />
                  <Skeleton className="h-4 w-20" />
                  <Skeleton className="h-4 w-28" />
                  <Skeleton className="h-4 flex-1" />
                </div>
              ))}
            </div>
          ) : logsError && !(recentLogs?.logs ?? []).length ? (
            <ErrorState error={logsErrorObj} onRetry={() => void refetchLogs()} variant="card" />
          ) : recentLogs && (recentLogs.logs ?? []).length > 0 ? (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-36">{t('CollectorPage.table.time')}</TableHead>
                  <TableHead className="w-24">{t('CollectorPage.table.type')}</TableHead>
                  <TableHead className="w-28">{t('CollectorPage.table.severity')}</TableHead>
                  <TableHead className="w-32">{t('CollectorPage.table.sourceIp')}</TableHead>
                  <TableHead>{t('CollectorPage.table.message')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(recentLogs.logs ?? []).map((log) => (
                  <TableRow key={log.id}>
                    <TableCell className="text-xs text-muted-foreground font-mono">
                      {log.timestamp && isValid(new Date(log.timestamp))
                        ? formatDateTime(new Date(log.timestamp), 'time')
                        : '-'}
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className="text-xs">
                        {log.source_type === 'snmp_trap' ? 'SNMP' : 'Syslog'}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={log.severity} />
                    </TableCell>
                    <TableCell className="text-xs font-mono">{log.source_ip}</TableCell>
                    <TableCell className="min-w-60 text-sm text-muted-foreground whitespace-normal [overflow-wrap:anywhere]">
                      {log.hostname && (
                        <span className="mr-2 font-medium text-foreground">{log.hostname}</span>
                      )}
                      {log.message}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <EmptyState
              icon={ScrollText}
              title={t('CollectorPage.empty.title')}
              description={t('CollectorPage.empty.description')}
              variant="card"
            />
          )}
        </CardContent>
      </Card>
    </div>
  );
}
