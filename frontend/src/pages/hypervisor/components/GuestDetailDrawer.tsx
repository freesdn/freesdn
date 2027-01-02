// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Hypervisor Module - Guest Detail Drawer
 * Slide-over panel showing VM/CT details when a row is clicked.
 * Includes overview, firewall rules, and config sections.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { useState, useEffect, useMemo, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Play,
  Power,
  RotateCcw,
  Shield,
  Settings,
  LayoutDashboard,
  Loader2,
  Cloud,
  RefreshCw,
  Save,
} from 'lucide-react';
import { useMayOperate } from '../useMayOperate';
import { useUIStore } from '@/stores';
import { ReadProblem } from '@/components/ui/empty-state';
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
  SheetDescription,
} from '@/components/ui/sheet';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Progress } from '@/components/ui/progress';
import { Skeleton } from '@/components/ui/skeleton';
import { ClosedTabPanels, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
import { CheckedInput } from '@/components/ui/checked-input';
import { netProblem } from '@/lib/netInput';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';

import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { DestructiveConfirmDialog } from '@/components/ui/destructive-confirm-dialog';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { WindowScopeLine } from '@/components/ui/window-scope';
import { hypervisorApi } from '@/lib/api';
import type { HypervisorVM } from '@/lib/api';
import { FirewallPanel } from './FirewallPanel';
import { clearableCloudInit, formatBytes, formatUptime, osTypeLabel } from './helpers';
import { statusText } from '@/lib/statusText';
import { statusBadge } from './StatusBadge';
import { getApiErrorMessage } from '@/lib/api/errors';
import { formatDecimal } from '@/lib/number';
import { pemProblem } from '@/lib/pemText';

interface GuestDetailDrawerProps {
  vm: HypervisorVM;
  controllerId: string;
  controllerName?: string;
  isOpen: boolean;
  onClose: () => void;
  onAction: (params: { node: string; vmType: string; vmid: number; action: string }) => void;
}

type Section = 'overview' | 'firewall' | 'config' | 'cloudinit';

export function GuestDetailDrawer({
  vm,
  controllerId,
  controllerName,
  isOpen,
  onClose,
  onAction,
}: GuestDetailDrawerProps) {
  const { t } = useTranslation('hypervisor');
  const mayOperate = useMayOperate();
  const readOnly = useUIStore((s) => s.readOnlyMode);
  const { toast } = useToast();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const [activeSection, setActiveSection] = useState<Section>('overview');

  // Shutdown and reboot reach the Proxmox host as soon as they are confirmed.
  const confirmPowerAction = async (action: 'shutdown' | 'reboot') => {
    const kind = vm.vm_type === 'lxc' ? t('GuestDetailDrawer.header.ct') : t('GuestDetailDrawer.header.vm');
    const name = vm.name || t('GuestDetailDrawer.header.vmFallback', { vmid: vm.vmid });
    const ok = await confirm({
      title: t(`GuestDetailDrawer.confirms.${action}`, { kind, vmid: vm.vmid }),
      description: t(`HypervisorPage.vmConfirm.${action}.description`, { name, kind, vmid: vm.vmid, node: vm.node }),
      items: [name],
      confirmLabel: t(`GuestDetailDrawer.actions.${action}`),
      destructive: true,
    });
    if (ok) onAction({ node: vm.node, vmType: vm.vm_type, vmid: vm.vmid, action });
  };

  // ── Config ───────────────────────────────────────────────────────────
  const configRead = useQuery({
    queryKey: ['hypervisor', 'guest-config', controllerId, vm.node, vm.vm_type, vm.vmid],
    queryFn: () =>
      hypervisorApi.getVMConfig(controllerId, vm.node, vm.vm_type, vm.vmid),
    enabled: isOpen && activeSection === 'config',
  });
  const { data: configResp, isLoading: configLoading } = configRead;
  const config: Record<string, unknown> = configResp?.data || {};

  // ── Pending config ───────────────────────────────────────────────────
  const { data: pendingResp } = useQuery({
    queryKey: ['hypervisor', 'guest-pending', controllerId, vm.node, vm.vm_type, vm.vmid],
    queryFn: () =>
      vm.vm_type === 'qemu'
        ? hypervisorApi.getVmPendingConfig(controllerId, vm.node, vm.vmid)
        : hypervisorApi.getContainerPendingConfig(controllerId, vm.node, vm.vmid),
    enabled: isOpen && activeSection === 'config',
  });
  const pendingItems: Array<{ key: string; value: unknown; pending?: unknown }> =
    pendingResp?.data || [];

  // ── CloudInit ─────────────────────────────────────────────────────────
  const ciRead = useQuery({
    queryKey: ['hypervisor', 'cloudinit', controllerId, vm.node, vm.vmid],
    queryFn: () => hypervisorApi.getCloudInit(controllerId, vm.node, vm.vmid),
    enabled: isOpen && activeSection === 'cloudinit' && vm.vm_type !== 'lxc',
  });
  const { data: ciResp, isLoading: ciLoading } = ciRead;
   
  const ciData: Record<string, any> = useMemo(() => ciResp?.data || {}, [ciResp?.data]);

  const [ciUser, setCiUser] = useState('');
  const [ciPassword, setCiPassword] = useState('');
  const [ciSshKeys, setCiSshKeys] = useState('');
  const [ciIpConfig, setCiIpConfig] = useState('');
  const [ciNameserver, setCiNameserver] = useState('');
  const [ciSearchDomain, setCiSearchDomain] = useState('');

  // Populate CloudInit form when data arrives. Sensitive fields
  // (cipassword, sshkeys, ipconfig0, cloud-init can carry inline
  // credentials in any of these) are NEVER pre-filled. The backend
  // redacts them server-side anyway,
  // but rendering ``"***"`` in a password input is misleading, the
  // operator would think their password literally became "***" or
  // would submit "***" as the new value. Empty fields communicate
  // the actual contract: "leave blank to keep, type new to change".
  //
  // A later reading (the server was away, a colleague saved) goes only into the fields nobody has changed here.
  const ciFilled = useRef<{ user: string; nameserver: string; searchDomain: string } | null>(null);
  useEffect(() => {
    if (ciData && activeSection === 'cloudinit') {
      const filled = ciFilled.current;
      const read = { user: ciData.ciuser || '', nameserver: ciData.nameserver || '', searchDomain: ciData.searchdomain || '' };
      ciFilled.current = read;
      setCiUser((typed) => (filled && typed !== filled.user ? typed : read.user));
      setCiNameserver((typed) => (filled && typed !== filled.nameserver ? typed : read.nameserver));
      setCiSearchDomain((typed) => (filled && typed !== filled.searchDomain ? typed : read.searchDomain));
      if (filled) return;
      // INTENTIONALLY blank, see comment above.
      setCiPassword('');
      setCiSshKeys('');
      // ipconfig0 is "ip=...,gw=...,password=..." on some images;
      // also blank by default. Operator can read the redacted server
      // value from the (Show current) hint instead.
      setCiIpConfig('');
    }
  }, [ciData, activeSection]);

  // Nothing typed differs from what Proxmox holds (the secret fields start blank): Save has nothing to stage.
  const ciKeysProblem = pemProblem(ciSshKeys, 'publicKeys');
  const ciUnchanged = !ciPassword && !ciSshKeys && !ciIpConfig
    && ciUser.trim() === (ciData?.ciuser || '')
    && ciNameserver.trim() === (ciData?.nameserver || '')
    && ciSearchDomain.trim() === (ciData?.searchdomain || '');

  const updateCiMutation = useMutation({
    mutationFn: () =>
      hypervisorApi.updateCloudInit(controllerId, vm.node, vm.vmid, {
        ciuser: clearableCloudInit(ciUser, ciData.ciuser),
        cipassword: ciPassword || undefined,
        sshkeys: ciSshKeys ? encodeURIComponent(ciSshKeys) : undefined,
        ipconfig0: ciIpConfig || undefined,
        nameserver: clearableCloudInit(ciNameserver, ciData.nameserver),
        searchdomain: clearableCloudInit(ciSearchDomain, ciData.searchdomain),
      }),
    onMutate: () => ({ user: ciUser, nameserver: ciNameserver, searchDomain: ciSearchDomain }),
    onSuccess: (_answer, _none, sent) => {
      // Saved: from here on the fields follow Proxmox again.
      ciFilled.current = sent;
      toast({ title: t('GuestDetailDrawer.toasts.cloudInitSaved') });
      // These three are never read back. Left in the form, the password stayed on screen and was sent again.
      setCiPassword('');
      setCiSshKeys('');
      setCiIpConfig('');
      queryClient.invalidateQueries({ queryKey: ['hypervisor', 'cloudinit'] });
    },
    onError: (err: any) => {
      toast({ title: t('GuestDetailDrawer.toasts.saveFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const regenerateCiMutation = useMutation({
    mutationFn: () => hypervisorApi.regenerateCloudInit(controllerId, vm.node, vm.vmid),
    onSuccess: () => {
      toast({ title: t('GuestDetailDrawer.toasts.cloudInitRegenerated') });
      queryClient.invalidateQueries({ queryKey: ['hypervisor', 'cloudinit'] });
    },
    onError: (err: any) => {
      toast({ title: t('GuestDetailDrawer.toasts.regenerateFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  // ── Firewall rule creation state ──────────────────────────────────────
  // Reset state when VM changes
  useEffect(() => {
    setActiveSection('overview');
    setRegenerateConfirmOpen(false);
    setCiUser('');
    setCiPassword('');
    setCiSshKeys('');
    setCiIpConfig('');
    setCiNameserver('');
    setCiSearchDomain('');
    ciFilled.current = null;
  }, [vm?.vmid]);

  const [regenerateConfirmOpen, setRegenerateConfirmOpen] = useState(false);

  // ── Config display helpers ────────────────────────────────────────────
  const pendingKeys = new Set(
    Array.isArray(pendingItems)
      ? pendingItems.filter((p: any) => p.pending !== undefined).map((p: any) => p.key)
      : []
  );

  const configEntries = Object.entries(config).filter(
    ([key]) => !['digest', 'description'].includes(key)
  );

  const sectionTabs: { key: Section; label: string; icon: typeof LayoutDashboard }[] = [
    { key: 'overview', label: t('GuestDetailDrawer.tabs.overview'), icon: LayoutDashboard },
    { key: 'firewall', label: t('GuestDetailDrawer.tabs.firewall'), icon: Shield },
    { key: 'config', label: t('GuestDetailDrawer.tabs.config'), icon: Settings },
    ...(vm.vm_type !== 'lxc'
      ? [{ key: 'cloudinit' as Section, label: t('GuestDetailDrawer.tabs.cloudInit'), icon: Cloud }]
      : []),
  ];

  return (
    <Sheet open={isOpen} onOpenChange={(open) => !open && onClose()}>
      <SheetContent side="right" className="overflow-y-auto sm:max-w-xl">
        <SheetHeader>
          <SheetTitle className="flex items-center gap-2">
            {statusBadge(vm.status)}
            <span>{vm.name || t('GuestDetailDrawer.header.vmFallback', { vmid: vm.vmid })}</span>
            <Badge variant="outline">
              {vm.vm_type === 'lxc' ? t('GuestDetailDrawer.header.ct') : t('GuestDetailDrawer.header.vm')} {vm.vmid}
            </Badge>
          </SheetTitle>
          <SheetDescription>
            {t('GuestDetailDrawer.header.nodeUptime', { node: vm.node, uptime: formatUptime(vm.uptime) })}
            {vm.ip_address ? t('GuestDetailDrawer.header.ipSuffix', { ip: vm.ip_address }) : ''}
            <WindowScopeLine />
          </SheetDescription>
        </SheetHeader>

        {/* Quick action buttons */}
        <div className="flex gap-2 mt-4">
          {vm.status === 'stopped' && (
            <Button
              disabled={!mayOperate || readOnly}
              size="sm"
              onClick={() =>
                onAction({ node: vm.node, vmType: vm.vm_type, vmid: vm.vmid, action: 'start' })
              }
            >
              <Play className="h-3 w-3 mr-1" /> {t('GuestDetailDrawer.actions.start')}
            </Button>
          )}
          {vm.status === 'paused' && (
            <Button
              disabled={!mayOperate || readOnly}
              size="sm"
              onClick={() =>
                onAction({ node: vm.node, vmType: vm.vm_type, vmid: vm.vmid, action: 'resume' })
              }
            >
              <Play className="h-3 w-3 mr-1" /> {t('HypervisorPage.vmActions.resume')}
            </Button>
          )}
          {vm.status === 'running' && (
            <>
              <Button
                disabled={!mayOperate || readOnly}
                size="sm"
                variant="outline"
                onClick={() => confirmPowerAction('shutdown')}
              >
                <Power className="h-3 w-3 mr-1" /> {t('GuestDetailDrawer.actions.shutdown')}
              </Button>
              <Button
                disabled={!mayOperate || readOnly}
                size="sm"
                variant="outline"
                onClick={() => confirmPowerAction('reboot')}
              >
                <RotateCcw className="h-3 w-3 mr-1" /> {t('GuestDetailDrawer.actions.reboot')}
              </Button>
            </>
          )}
        </div>

        {/* Above the tabs: it is about Cloud-Init below as much as about the buttons above. */}
        {readOnly && <p className="mt-3 text-sm text-muted-foreground">{t('DeleteGuestDialog.readOnly')}</p>}

        {/* Section tabs */}
        <Tabs value={activeSection} onValueChange={(next) => setActiveSection(next as Section)} className="mt-4">
        <TabsList>
          {sectionTabs.map(({ key, label, icon: Icon }) => (
            <TabsTrigger key={key} value={key}>
              <Icon className="mr-1.5 h-3.5 w-3.5" />
              {label}
            </TabsTrigger>
          ))}
        </TabsList>
        <ClosedTabPanels tabs={sectionTabs} open={activeSection} />
        <TabsContent value={activeSection}>

        {/* ── Overview section ─────────────────────────────────────────────── */}
        {activeSection === 'overview' && (
          <div className="space-y-4 mt-4">
            <div className="grid grid-cols-2 gap-4">
              <div>
                <p className="text-xs text-muted-foreground">{t('GuestDetailDrawer.overview.cpu')}</p>
                <Progress value={vm.cpu_percent} className="h-2 mt-1" />
                <p className="text-sm mt-1">
                  {t('GuestDetailDrawer.overview.cpuValue', { percent: formatDecimal(vm.cpu_percent, 1), count: vm.cpu_cores })}
                </p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">{t('GuestDetailDrawer.overview.memory')}</p>
                <Progress value={vm.memory_percent} className="h-2 mt-1" />
                <p className="text-sm mt-1">
                  {t('GuestDetailDrawer.overview.memoryValue', { used: formatDecimal(vm.memory_used_mb, 0), total: formatDecimal(vm.memory_mb, 0) })}
                </p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">{t('GuestDetailDrawer.overview.disk')}</p>
                <Progress value={vm.disk_percent} className="h-2 mt-1" />
                <p className="text-sm mt-1">
                  {t('GuestDetailDrawer.overview.diskValue', { used: formatDecimal(vm.disk_used_gb, 1), total: formatDecimal(vm.disk_gb, 1) })}
                </p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">{t('GuestDetailDrawer.overview.node')}</p>
                <p className="text-sm font-medium">{vm.node}</p>
                <p className="text-xs text-muted-foreground">
                  {t('GuestDetailDrawer.overview.uptime', { uptime: formatUptime(vm.uptime) })}
                </p>
              </div>
            </div>

            {(vm.net_in > 0 || vm.net_out > 0) && (
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <p className="text-xs text-muted-foreground">{t('GuestDetailDrawer.overview.networkIn')}</p>
                  <p className="text-sm">{formatBytes(vm.net_in)}</p>
                </div>
                <div>
                  <p className="text-xs text-muted-foreground">{t('GuestDetailDrawer.overview.networkOut')}</p>
                  <p className="text-sm">{formatBytes(vm.net_out)}</p>
                </div>
              </div>
            )}

            <div className="grid grid-cols-2 gap-4 pt-2 border-t">
              {vm.ip_address && (
                <div>
                  <p className="text-xs text-muted-foreground">{t('GuestDetailDrawer.overview.ipAddress')}</p>
                  <p className="text-sm font-mono">{vm.ip_address}</p>
                </div>
              )}
              {vm.os_type && (
                <div>
                  <p className="text-xs text-muted-foreground">{t('GuestDetailDrawer.overview.osType')}</p>
                  <p className="text-sm">{vm.os_type === 'other' ? t('GuestDetailDrawer.overview.osOther') : osTypeLabel(vm.os_type)}</p>
                </div>
              )}
              {vm.ha_state && (
                <div>
                  <p className="text-xs text-muted-foreground">{t('GuestDetailDrawer.overview.haState')}</p>
                  <Badge variant="outline" className="text-xs">
                    {statusText(t, vm.ha_state)}
                  </Badge>
                </div>
              )}
              {vm.lock && (
                <div>
                  <p className="text-xs text-muted-foreground">{t('GuestDetailDrawer.overview.lock')}</p>
                  <Badge variant="destructive" className="text-xs">
                    {vm.lock}
                  </Badge>
                </div>
              )}
              {vm.tags.length > 0 && (
                <div className="col-span-2">
                  <p className="text-xs text-muted-foreground mb-1">{t('GuestDetailDrawer.overview.tags')}</p>
                  <div className="flex gap-1 flex-wrap">
                    {vm.tags.map((tag) => (
                      <Badge key={tag} variant="outline" className="text-xs">
                        {tag}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {activeSection === 'firewall' && <FirewallPanel controllerId={controllerId} controllerName={controllerName} guest={vm} />}

        {/* ── Config section ───────────────────────────────────────────────── */}
        {activeSection === 'config' && (
          <div className="space-y-4 mt-4">
            <h3 className="text-sm font-medium">{t('GuestDetailDrawer.config.heading')}</h3>
            <ReadProblem read={configRead} message={t('GuestDetailDrawer.config.loadError')} />
            {configRead.isError && !configResp ? null : configLoading ? (
              <Skeleton className="h-48" />
            ) : configEntries.length === 0 ? (
              <p className="text-sm text-muted-foreground py-4">
                {t('GuestDetailDrawer.config.empty')}
              </p>
            ) : (
              <div className="border rounded-md overflow-hidden">
                <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-[160px]">{t('GuestDetailDrawer.config.colKey')}</TableHead>
                      <TableHead>{t('GuestDetailDrawer.config.colValue')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {configEntries.map(([key, value]) => (
                      <TableRow key={key}>
                        <TableCell className="font-mono text-xs font-medium">
                          {key}
                          {pendingKeys.has(key) && (
                            <Badge variant="outline" className="ml-1 text-[9px] text-warning">
                              {t('GuestDetailDrawer.config.pending')}
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground wrap-anywhere max-w-[300px]">
                          {String(value)}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
                </div>
              </div>
            )}
          </div>
        )}

        {/* ── Cloud-Init section ──────────────────────────────────────────── */}
        {activeSection === 'cloudinit' && vm.vm_type !== 'lxc' && (
          <div className="space-y-4 mt-4">
            <h3 className="text-sm font-medium">{t('GuestDetailDrawer.cloudInit.heading')}</h3>
            <ReadProblem read={ciRead} message={t('GuestDetailDrawer.cloudInit.loadError')} />
            {ciRead.isError && !ciResp ? null : ciLoading ? (
              <Skeleton className="h-48" />
            ) : (
              <div className="space-y-3">
                <div>
                  <Label className="text-xs">{t('GuestDetailDrawer.cloudInit.user')}</Label>
                  <Input verbatim aria-label={t('GuestDetailDrawer.cloudInit.user')}
                    className="h-8"
                    value={ciUser}
                    onChange={(e) => setCiUser(e.target.value)}
                    placeholder="root"
                  />
                </div>
                <div>
                  <Label className="text-xs">{t('GuestDetailDrawer.cloudInit.password')}</Label>
                  <Input aria-label={t('GuestDetailDrawer.cloudInit.password')}
                    className="h-8"
                    type="password"
                    value={ciPassword}
                    onChange={(e) => setCiPassword(e.target.value)}
                    placeholder={t('GuestDetailDrawer.cloudInit.passwordPlaceholder')}
                    autoComplete="new-password"
                  />
                </div>
                <div>
                  <Label className="text-xs">{t('GuestDetailDrawer.cloudInit.sshKeys')}</Label>
                  <Textarea spellCheck={false} aria-label={t('GuestDetailDrawer.cloudInit.sshKeys')}
                    className="text-xs font-mono min-h-[80px]"
                    value={ciSshKeys}
                    onChange={(e) => setCiSshKeys(e.target.value)}
                    placeholder={t('GuestDetailDrawer.cloudInit.sshKeysPlaceholder')}
                    aria-invalid={ciKeysProblem ? true : undefined}
                    aria-describedby={ciKeysProblem ? 'cloud-init-keys-problem' : undefined}
                  />
                  {ciKeysProblem && <p id="cloud-init-keys-problem" role="alert" className="mt-1 text-xs text-destructive">{ciKeysProblem}</p>}
                </div>
                <div>
                  <Label className="text-xs">{t('GuestDetailDrawer.cloudInit.ipConfig')}</Label>
                  <Input aria-label={t('GuestDetailDrawer.cloudInit.ipConfig')}
                    className="h-8 font-mono"
                    value={ciIpConfig}
                    onChange={(e) => setCiIpConfig(e.target.value)}
                    placeholder={t('GuestDetailDrawer.cloudInit.ipConfigPlaceholder')}
                  />
                  <p className="mt-1 text-xs text-muted-foreground">{t('GuestDetailDrawer.cloudInit.ipConfigHint')}</p>
                </div>
                <div>
                  <Label className="text-xs">{t('GuestDetailDrawer.cloudInit.nameserver')}</Label>
                  <CheckedInput check="addressList" aria-label={t('GuestDetailDrawer.cloudInit.nameserver')}
                    className="h-8 font-mono"
                    value={ciNameserver}
                    onChange={(e) => setCiNameserver(e.target.value)}
                    placeholder="8.8.8.8"
                  />
                </div>
                <div>
                  <Label className="text-xs">{t('GuestDetailDrawer.cloudInit.searchDomain')}</Label>
                  <Input verbatim aria-label={t('GuestDetailDrawer.cloudInit.searchDomain')}
                    className="h-8"
                    value={ciSearchDomain}
                    onChange={(e) => setCiSearchDomain(e.target.value)}
                    placeholder="example.com"
                  />
                </div>
                <div className="flex gap-2 pt-2">
                  <Button
                    size="sm"
                    onClick={() => updateCiMutation.mutate()}
                    disabled={!mayOperate || readOnly || updateCiMutation.isPending || ciUnchanged || !!ciKeysProblem || netProblem('addressList', ciNameserver)}
                  >
                    {updateCiMutation.isPending ? (
                      <Loader2 className="h-3 w-3 mr-1 animate-spin" />
                    ) : (
                      <Save className="h-3 w-3 mr-1" />
                    )}
                    {t('GuestDetailDrawer.cloudInit.save')}
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => setRegenerateConfirmOpen(true)}
                    disabled={!mayOperate || readOnly || regenerateCiMutation.isPending}
                  >
                    {regenerateCiMutation.isPending ? (
                      <Loader2 className="h-3 w-3 mr-1 animate-spin" />
                    ) : (
                      <RefreshCw className="h-3 w-3 mr-1" />
                    )}
                    {t('GuestDetailDrawer.cloudInit.regenerateDrive')}
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}

        </TabsContent>
        </Tabs>

        {/* Typed-confirm dialogs for irreversible actions (replace native confirm()) */}
        <DestructiveConfirmDialog
          open={regenerateConfirmOpen}
          onOpenChange={setRegenerateConfirmOpen}
          title={t('GuestDetailDrawer.cloudInit.regenerateDrive')}
          description={t('GuestDetailDrawer.confirms.regenerate')}
          confirmationText="REGENERATE"
          confirmLabel={t('GuestDetailDrawer.cloudInit.regenerateDrive')}
          isPending={regenerateCiMutation.isPending}
          onConfirm={() => {
            regenerateCiMutation.mutate();
            setRegenerateConfirmOpen(false);
          }}
        />
      </SheetContent>
    </Sheet>
  );
}
