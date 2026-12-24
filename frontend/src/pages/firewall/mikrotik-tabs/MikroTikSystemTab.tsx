// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * MikroTikSystemTab · RouterOS identity, time/NTP, and resource usage.
 *
 * Mirrors the GatewaySystemTab structure (self-contained queries, shadcn
 * cards). Reads aggregate via the single ``/system/info`` endpoint;
 * identity-name and NTP edits stage a ``mikrotik.system.identity``
 * / ``mikrotik.system.ntp`` change (apply requires adapter wiring,
 * stage is the canonical UI contract here).
 */
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  Cpu,
  HardDrive,
  Loader2,
  Pencil,
  RefreshCw,
  Server,
  Timer,
} from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Checkbox } from '@/components/ui/checkbox';
import { ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import { useToast } from '@/hooks/use-toast';
import { getApiErrorMessage, mikrotikApi } from '@/lib/api';
import { formatBytes as formatByteSize } from '@/lib/bytes';
import { flagOn } from '@/lib/vendorFlag';

import { pollUntilFinal } from '@/lib/api/liveRead';
export interface MikroTikSystemTabProps {
  controllerId: string;
  isActive: boolean;
  /**
   * Display name of the controller (e.g. "edge-rtr-1"). Surfaced in
   * error/success toasts so operators managing multi-router fleets know
   * which router an error came from. Optional for backward-compat with
   * older test callers; falls back to "controller" when omitted.
   */
  gatewayName?: string;
}

const SYSTEM_INFO_KEY = (cid: string) => ['mikrotik', cid, 'system-info'];

function fmtBytes(value: unknown): string {
  if (value === undefined || value === null || value === '') return '-';
  const num = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(num) || num <= 0) return String(value);
  return formatByteSize(num, { fixed: true, iec: true });
}

function fmtUptime(value: unknown): string {
  // RouterOS uptime is already a friendly string like "1w2d3h4m5s".
  if (typeof value === 'string' && value.length > 0) return value;
  return '-';
}

function asString(value: unknown): string {
  if (value === undefined || value === null) return '-';
  if (typeof value === 'string') return value || '-';
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return '-';
}

export function MikroTikSystemTab({
  controllerId,
  isActive,
  gatewayName,
}: MikroTikSystemTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (adapter_mikrotik_system.py).
  const mayWrite = useMayWrite('network:write');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const ctx = gatewayName ? `${gatewayName}: ` : '';
  const [identityOpen, setIdentityOpen] = useState(false);
  const [ntpOpen, setNtpOpen] = useState(false);
  const [identityName, setIdentityName] = useState('');
  const [ntpPrimary, setNtpPrimary] = useState('');
  const [ntpSecondary, setNtpSecondary] = useState('');
  // The router's servers are not read here, and the change replaces its whole list: it takes a yes to that.
  const [ntpReplace, setNtpReplace] = useState(false);

  const {
    data: infoResp,
    isLoading,
    isError,
    error,
    refetch,
    isFetching,
    dataUpdatedAt,
  } = useQuery({
    queryKey: SYSTEM_INFO_KEY(controllerId),
    queryFn: () => mikrotikApi.getSystemInfo(controllerId),
    enabled: !!controllerId && isActive,
    refetchInterval: pollUntilFinal(30_000),
  });

  const info = infoResp?.data;
  const identity = info?.identity ?? {};
  const resource = info?.resource ?? {};
  const routerboard = info?.routerboard ?? {};
  const clock = info?.clock ?? {};
  const health = info?.health ?? [];

  // Each open starts from the router's current name. Seeding it once from the read left a cancelled edit in the field
  // for the next open, shown as if it were the name (until 2026-12-08).
  const openIdentity = () => {
    setIdentityName(typeof identity.name === 'string' ? identity.name : '');
    setIdentityOpen(true);
  };

  const identityMutation = useMutation({
    mutationFn: (name: string) => mikrotikApi.stageIdentityUpdate(controllerId, name),
    onSuccess: () => {
      toast({
        title: t('MikroTikSystemTab.toasts.identityStaged.title'),
        description: t('MikroTikSystemTab.toasts.identityStaged.description'),
      });
      setIdentityOpen(false);
      queryClient.invalidateQueries({ queryKey: SYSTEM_INFO_KEY(controllerId) });
    },
    onError: (err) => {
      toast({
        title: `${ctx}${t('MikroTikSystemTab.toasts.identityFailed.title')}`,
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const canSaveNtp = ntpReplace && ntpPrimary.trim().length > 0;
  const ntpMutation = useMutation({
    mutationFn: ({ primary, secondary }: { primary: string; secondary: string }) =>
      mikrotikApi.stageNtpUpdate(
        controllerId,
        primary.trim() || null,
        secondary.trim() || null,
      ),
    onSuccess: () => {
      toast({
        title: t('MikroTikSystemTab.toasts.ntpStaged.title'),
        description: t('MikroTikSystemTab.toasts.ntpStaged.description'),
      });
      setNtpOpen(false);
      queryClient.invalidateQueries({ queryKey: SYSTEM_INFO_KEY(controllerId) });
    },
    onError: (err) => {
      toast({
        title: `${ctx}${t('MikroTikSystemTab.toasts.ntpFailed.title')}`,
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  if (isLoading) {
    return (
      <div className="flex items-center justify-center py-16 text-muted-foreground">
        <Loader2 className="h-5 w-5 animate-spin mr-2" />
        {t('MikroTikSystemTab.loading')}
      </div>
    );
  }

  // One failed poll must not close the dialog somebody types in: the last answer stays, with its age.
  if (!info) {
    return (
      <ErrorState
        message={
          error
            ? getApiErrorMessage(error, t('MikroTikSystemTab.error.loadFailed'))
            : t('MikroTikSystemTab.error.noInfo')
        }
        onRetry={() => refetch()}
      />
    );
  }

  // RouterOS REST answers every value as a string ("4294967296"), and the backend passes it through: reading
  // only numbers left RAM used at "-" on every real router.
  const memNumber = (v: unknown): number | undefined => {
    const n = typeof v === 'number' ? v : typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN;
    return Number.isFinite(n) ? n : undefined;
  };
  const memTotal = memNumber(resource['total-memory']);
  const memFree = memNumber(resource['free-memory']);
  const memUsed = memTotal !== undefined && memFree !== undefined ? memTotal - memFree : undefined;

  const cpuLoad = resource['cpu-load'];

  return (
    <div className="space-y-6">
      <StaleReadBanner show={isError} updatedAt={dataUpdatedAt} onRetry={() => void refetch()} />
      <div className="flex items-center justify-between">
        <div className="text-sm text-muted-foreground">
          {t('MikroTikSystemTab.liveState')}
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => refetch()}
          disabled={isFetching}
        >
          {isFetching ? (
            <Loader2 className="h-4 w-4 animate-spin mr-1" />
          ) : (
            <RefreshCw className="h-4 w-4 mr-1" />
          )}
          {t('MikroTikSystemTab.actions.refresh')}
        </Button>
      </div>

      {/* Identity */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex items-center justify-between">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Server className="h-4 w-4" /> {t('MikroTikSystemTab.identity.title')}
              </CardTitle>
              <CardDescription>{t('MikroTikSystemTab.identity.description')}</CardDescription>
            </div>
            <Button disabled={!mayWrite} size="sm" variant="outline" onClick={openIdentity}>
              <Pencil className="h-3.5 w-3.5 mr-1" aria-hidden="true" /> {t('MikroTikSystemTab.actions.editName')}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-sm">
            <div>
              <dt className="text-muted-foreground">{t('MikroTikSystemTab.identity.fields.name')}</dt>
              <dd className="font-medium">{asString(identity.name)}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t('MikroTikSystemTab.identity.fields.board')}</dt>
              <dd className="font-medium">
                {asString(resource['board-name'] ?? routerboard.model)}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t('MikroTikSystemTab.identity.fields.version')}</dt>
              <dd className="font-medium">{asString(resource.version)}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t('MikroTikSystemTab.identity.fields.architecture')}</dt>
              <dd className="font-medium">
                {asString(resource['architecture-name'])}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t('MikroTikSystemTab.identity.fields.serial')}</dt>
              <dd className="font-mono text-xs">
                {asString(routerboard['serial-number'])}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t('MikroTikSystemTab.identity.fields.factoryFirmware')}</dt>
              <dd className="font-medium">
                {asString(routerboard['factory-firmware'])}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t('MikroTikSystemTab.identity.fields.currentFirmware')}</dt>
              <dd className="font-medium">
                {asString(routerboard['current-firmware'])}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t('MikroTikSystemTab.identity.fields.upgradeAvailable')}</dt>
              <dd className="font-medium">
                {/* RouterOS fills this in also when that firmware is the one installed. Both are the RouterBOARD's boot
                    firmware, not the RouterOS version. */}
                {routerboard['upgrade-firmware'] && routerboard['upgrade-firmware'] === routerboard['current-firmware']
                  ? t('MikroTikSystemTab.identity.noUpgrade')
                  : asString(routerboard['upgrade-firmware'])}
              </dd>
            </div>
          </dl>
        </CardContent>
      </Card>

      {/* Time + NTP */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex items-center justify-between">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Timer className="h-4 w-4" /> {t('MikroTikSystemTab.time.title')}
              </CardTitle>
              <CardDescription>{t('MikroTikSystemTab.time.description')}</CardDescription>
            </div>
            <Button
              disabled={!mayWrite}
              size="sm"
              variant="outline"
              onClick={() => {
                setNtpPrimary('');
                setNtpSecondary('');
                setNtpReplace(false);
                setNtpOpen(true);
              }}
            >
              <Pencil className="h-3.5 w-3.5 mr-1" aria-hidden="true" /> {t('MikroTikSystemTab.actions.editNtp')}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-sm">
            <div>
              <dt className="text-muted-foreground">{t('MikroTikSystemTab.time.fields.date')}</dt>
              <dd className="font-mono">{asString(clock.date)}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t('MikroTikSystemTab.time.fields.time')}</dt>
              <dd className="font-mono">{asString(clock.time)}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t('MikroTikSystemTab.time.fields.timezone')}</dt>
              <dd className="font-medium">{asString(clock['time-zone-name'])}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t('MikroTikSystemTab.time.fields.dst')}</dt>
              <dd>
                {/* RouterOS sends "true" / "false" as text: the raw string printed "false", and as a truthy value it
                    lit the badge as if daylight saving were on. */}
                <Badge variant={flagOn(clock['dst-active']) ? 'default' : 'secondary'}>
                  {clock['dst-active'] === undefined || clock['dst-active'] === null || clock['dst-active'] === ''
                    ? t('MikroTikSystemTab.time.dstUnknown')
                    : flagOn(clock['dst-active'])
                      ? t('MikroTikSystemTab.time.dstOn')
                      : t('MikroTikSystemTab.time.dstOff')}
                </Badge>
              </dd>
            </div>
          </dl>
          <div className="mt-3 flex items-start gap-2 rounded-md border border-warning/30 bg-warning/5 p-3 text-xs">
            <AlertTriangle className="h-4 w-4 text-warning flex-shrink-0 mt-0.5" />
            <p>
              {t('MikroTikSystemTab.time.ntpNotice')}
            </p>
          </div>
        </CardContent>
      </Card>

      {/* Resource usage */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2">
            <Cpu className="h-4 w-4" /> {t('MikroTikSystemTab.resource.title')}
          </CardTitle>
          <CardDescription>{t('MikroTikSystemTab.resource.description')}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="rounded-lg border p-3">
              <div className="flex items-center gap-2 text-muted-foreground text-xs">
                <Cpu className="h-3.5 w-3.5" /> {t('MikroTikSystemTab.resource.cpuLoad')}
              </div>
              <div className="text-2xl font-semibold mt-1">
                {cpuLoad !== undefined && cpuLoad !== null ? `${String(cpuLoad)}%` : '-'}
              </div>
              <div className="text-xs text-muted-foreground mt-1">
                {t('MikroTikSystemTab.resource.cpuDetail', {
                  cpu: asString(resource.cpu),
                  count: asString(resource['cpu-count']),
                  freq: asString(resource['cpu-frequency']),
                })}
              </div>
            </div>
            <div className="rounded-lg border p-3">
              <div className="flex items-center gap-2 text-muted-foreground text-xs">
                <HardDrive className="h-3.5 w-3.5" /> {t('MikroTikSystemTab.resource.ramUsed')}
              </div>
              <div className="text-2xl font-semibold mt-1">
                {memUsed !== undefined ? fmtBytes(memUsed) : '-'}
              </div>
              <div className="text-xs text-muted-foreground mt-1">
                {t('MikroTikSystemTab.resource.ofTotal', {
                  total: fmtBytes(resource['total-memory']),
                })}
              </div>
            </div>
            <div className="rounded-lg border p-3">
              <div className="flex items-center gap-2 text-muted-foreground text-xs">
                <HardDrive className="h-3.5 w-3.5" /> {t('MikroTikSystemTab.resource.diskFree')}
              </div>
              <div className="text-2xl font-semibold mt-1">
                {fmtBytes(resource['free-hdd-space'])}
              </div>
              <div className="text-xs text-muted-foreground mt-1">
                {t('MikroTikSystemTab.resource.ofTotal', {
                  total: fmtBytes(resource['total-hdd-space']),
                })}
              </div>
            </div>
            <div className="rounded-lg border p-3">
              <div className="flex items-center gap-2 text-muted-foreground text-xs">
                <Timer className="h-3.5 w-3.5" /> {t('MikroTikSystemTab.resource.uptime')}
              </div>
              <div className="text-2xl font-semibold mt-1">
                {fmtUptime(resource.uptime)}
              </div>
              <div className="text-xs text-muted-foreground mt-1">
                {t('MikroTikSystemTab.resource.build', {
                  build: asString(resource['build-time']),
                })}
              </div>
            </div>
          </div>

          {health.length > 0 && (
            <div className="mt-4">
              <h3 className="text-sm font-medium mb-2">{t('MikroTikSystemTab.health.title')}</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b text-left text-muted-foreground">
                      <th className="px-3 py-2 font-medium">{t('MikroTikSystemTab.health.columns.sensor')}</th>
                      <th className="px-3 py-2 font-medium">{t('MikroTikSystemTab.health.columns.value')}</th>
                      <th className="px-3 py-2 font-medium">{t('MikroTikSystemTab.health.columns.type')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {health.map((row, i) => (
                      <tr key={i} className="border-b last:border-0">
                        <td className="px-3 py-2 font-medium">{asString(row.name)}</td>
                        <td className="px-3 py-2 font-mono">{asString(row.value)}</td>
                        <td className="px-3 py-2">{asString(row.type)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Identity edit dialog */}
      <Dialog open={identityOpen} onOpenChange={(o) => { if (!identityMutation.isPending) setIdentityOpen(o); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('MikroTikSystemTab.identityDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('MikroTikSystemTab.identityDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); identityMutation.mutate(identityName.trim()); }}>
          <div className="space-y-2">
            <Label htmlFor="mikrotik-identity-name">{t('MikroTikSystemTab.identityDialog.nameLabel')}</Label>
            <Input verbatim
              id="mikrotik-identity-name"
              value={identityName}
              onChange={(e) => setIdentityName(e.target.value)}
              placeholder="MyRouter"
              autoFocus
            />
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setIdentityOpen(false)}>
              {t('MikroTikSystemTab.actions.cancel')}
            </Button>
            <Button
              type="submit"
              disabled={identityMutation.isPending || identityName.trim().length === 0}
            >
              {identityMutation.isPending && (
                <Loader2 className="h-4 w-4 animate-spin mr-1" />
              )}
              {t('MikroTikSystemTab.actions.stageChange')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* NTP edit dialog */}
      <Dialog open={ntpOpen} onOpenChange={(o) => { if (!ntpMutation.isPending) setNtpOpen(o); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('MikroTikSystemTab.ntpDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('MikroTikSystemTab.ntpDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); if (canSaveNtp) ntpMutation.mutate({ primary: ntpPrimary, secondary: ntpSecondary }); }}>
          <div className="space-y-3">
            <div className="space-y-2">
              <Label htmlFor="mikrotik-ntp-primary">{t('MikroTikSystemTab.ntpDialog.primaryLabel')}</Label>
              <Input verbatim
                id="mikrotik-ntp-primary"
                value={ntpPrimary}
                onChange={(e) => setNtpPrimary(e.target.value)}
                placeholder="0.pool.ntp.org"
                autoFocus
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="mikrotik-ntp-secondary">{t('MikroTikSystemTab.ntpDialog.secondaryLabel')}</Label>
              <Input verbatim
                id="mikrotik-ntp-secondary"
                value={ntpSecondary}
                onChange={(e) => setNtpSecondary(e.target.value)}
                placeholder="1.pool.ntp.org"
              />
            </div>
            <div className="space-y-2 rounded-md border border-warning/30 bg-warning/5 p-3 text-sm">
              <p id="mikrotik-ntp-replace-note">{t('MikroTikSystemTab.ntpDialog.replaceNote')}</p>
              <div className="flex items-center gap-2">
                <Checkbox
                  id="mikrotik-ntp-replace"
                  checked={ntpReplace}
                  onCheckedChange={(v) => setNtpReplace(v === true)}
                  aria-describedby="mikrotik-ntp-replace-note"
                />
                <Label htmlFor="mikrotik-ntp-replace">{t('MikroTikSystemTab.ntpDialog.replaceConfirm')}</Label>
              </div>
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setNtpOpen(false)}>
              {t('MikroTikSystemTab.actions.cancel')}
            </Button>
            <Button
              type="submit"
              disabled={ntpMutation.isPending || !canSaveNtp}
            >
              {ntpMutation.isPending && (
                <Loader2 className="h-4 w-4 animate-spin mr-1" />
              )}
              {t('MikroTikSystemTab.actions.stageChange')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
