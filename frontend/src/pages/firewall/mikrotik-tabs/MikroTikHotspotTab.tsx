// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * MikroTikHotspotTab · RouterOS captive-portal Hotspot servers,
 * user-profiles, active sessions.
 *
 * Three sub-tables:
 * - Servers (``/ip/hotspot``): per-interface server binding. Full CRUD
 *   via stage (``mikrotik.hotspot.server``).
 * - User profiles (``/ip/hotspot/user/profile``): rate / quota /
 *   keepalive templates. Full CRUD via stage
 *   (``mikrotik.hotspot.user_profile``).
 * - Active users (``/ip/hotspot/active``): read-only. Each row has a
 *   "Disconnect" action that's disabled because the adapter
 *   doesn't expose ``delete_hotspot_active`` yet, the button surfaces
 *   the gap to operators without crashing. Wiring the disconnect
 *   client method is planned for a later release.
 *
 * Note: this is the *captive portal* feature, not WiFi authentication.
 * It's most often used for guest networks. The user-profile rate limits
 * are kbit/s tokens (RouterOS quirk), operators should test before
 * trusting a freshly staged limit.
 */
import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Loader2,
  Pencil,
  Plus,
  Power,
  PowerOff,
  RefreshCw,
  Trash2,
  UserCheck,
  Users,
  Wifi,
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
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { useToast } from '@/hooks/use-toast';
import { editToStage, givenFields, routerosEdit } from './_shared/routerosEdit';
import {
  getApiErrorMessage,
  mikrotikApi,
  type MikroTikHotspotServer,
  type MikroTikHotspotUserProfile,
} from '@/lib/api';
import { getRouterId } from './_shared';
import { formatDeviceSpan } from '@/lib/duration';
import { flagOn } from '@/lib/vendorFlag';

import { ListCut } from './_shared/ListCut';
import { RowStepsFoot, useRowSteps } from './_shared/RowSteps';
import { pollUntilFinal } from '@/lib/api/liveRead';
export interface MikroTikHotspotTabProps {
  controllerId: string;
  isActive: boolean;
  /** Display name of the controller, surfaced in error toasts. */
  gatewayName?: string;
}

const SERVERS_KEY = (cid: string) => ['mikrotik', cid, 'hotspot-servers'];
const PROFILES_KEY = (cid: string) => ['mikrotik', cid, 'hotspot-user-profiles'];
const ACTIVE_KEY = (cid: string) => ['mikrotik', cid, 'hotspot-active'];

type ServerForm = {
  name: string;
  iface: string;
  pool: string;
  profile: string;
};

type ProfileForm = {
  name: string;
  rateLimit: string;
  sessionTimeout: string;
  idleTimeout: string;
  sharedUsers: string;
};

/** The hotspot server as RouterOS names it, trimmed. No comment: RouterOS keeps none on a hotspot server. */
function serverRos(f: ServerForm): Record<string, string> {
  return { name: f.name.trim(), interface: f.iface.trim(), 'address-pool': f.pool.trim(), profile: f.profile.trim() };
}

function serverFormOf(row: MikroTikHotspotServer): ServerForm {
  return {
    name: typeof row.name === 'string' ? row.name : '',
    iface: typeof row.interface === 'string' ? row.interface : '',
    pool: typeof row['address-pool'] === 'string' ? row['address-pool'] : '',
    profile: typeof row.profile === 'string' ? row.profile : '',
  };
}

/**
 * What a user profile edit may empty: RouterOS 7.25.2 reads an empty rate limit as no limit, an empty idle timeout as
 * none and an empty shared-users as unlimited (main agent's lab check, 0b2605ce7). Its session timeout it refuses.
 */
const PROFILE_CLEARABLE: ReadonlySet<string> = new Set(['comment', 'rate-limit', 'idle-timeout', 'shared-users']);

/** The user profile as RouterOS names it, trimmed. */
function profileRos(f: ProfileForm): Record<string, string> {
  return {
    name: f.name.trim(),
    'rate-limit': f.rateLimit.trim(),
    'session-timeout': f.sessionTimeout.trim(),
    'idle-timeout': f.idleTimeout.trim(),
    'shared-users': f.sharedUsers.trim(),
  };
}

function profileFormOf(row: MikroTikHotspotUserProfile): ProfileForm {
  return {
    name: typeof row.name === 'string' ? row.name : '',
    rateLimit: typeof row['rate-limit'] === 'string' ? row['rate-limit'] : '',
    sessionTimeout: typeof row['session-timeout'] === 'string' ? row['session-timeout'] : '',
    idleTimeout: typeof row['idle-timeout'] === 'string' ? row['idle-timeout'] : '',
    sharedUsers:
      typeof row['shared-users'] === 'string'
        ? row['shared-users']
        : typeof row['shared-users'] === 'number'
          ? String(row['shared-users'])
          : '',
  };
}

const BLANK_SERVER: ServerForm = {
  name: '',
  iface: '',
  pool: '',
  profile: '',
};

const BLANK_PROFILE: ProfileForm = {
  name: '',
  rateLimit: '',
  sessionTimeout: '',
  idleTimeout: '',
  sharedUsers: '',
};

function asStr(value: unknown): string {
  if (value === undefined || value === null) return '-';
  if (typeof value === 'string') return value || '-';
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return '-';
}

type DeleteTarget =
  | { kind: 'server'; row: MikroTikHotspotServer }
  | { kind: 'profile'; row: MikroTikHotspotUserProfile };

export function MikroTikHotspotTab({
  controllerId,
  isActive,
  gatewayName,
}: MikroTikHotspotTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (adapter_mikrotik_hotspot.py).
  const mayWrite = useMayWrite('network:write');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const ctx = gatewayName ? `${gatewayName}: ` : '';

  const [serverFormOpen, setServerFormOpen] = useState(false);
  const [editingServer, setEditingServer] =
    useState<MikroTikHotspotServer | null>(null);
  const [serverForm, setServerForm] = useState<ServerForm>(BLANK_SERVER);

  const [profileFormOpen, setProfileFormOpen] = useState(false);
  const [editingProfile, setEditingProfile] =
    useState<MikroTikHotspotUserProfile | null>(null);
  const [profileForm, setProfileForm] = useState<ProfileForm>(BLANK_PROFILE);

  const [deleteTarget, setDeleteTarget] = useState<DeleteTarget | null>(null);

  const servers = useQuery({
    queryKey: SERVERS_KEY(controllerId),
    queryFn: () => mikrotikApi.getHotspotServers(controllerId),
    enabled: !!controllerId && isActive,
    refetchInterval: pollUntilFinal(60_000),
  });

  const profiles = useQuery({
    queryKey: PROFILES_KEY(controllerId),
    queryFn: () => mikrotikApi.getHotspotUserProfiles(controllerId),
    enabled: !!controllerId && isActive,
    refetchInterval: pollUntilFinal(60_000),
  });

  const active = useQuery({
    queryKey: ACTIVE_KEY(controllerId),
    queryFn: () => mikrotikApi.getHotspotActive(controllerId),
    enabled: !!controllerId && isActive,
    refetchInterval: pollUntilFinal(15_000),
  });

  // MEDIUM-4: memoise so dependent consumers don't see a fresh array
  // identity every render (would otherwise force `key` reuse + churn
  // through the active-sessions virtual list when adds it).
  const serverRows: MikroTikHotspotServer[] = useMemo(
    () => servers.data?.data.items ?? [],
    [servers.data],
  );
  const profileRows: MikroTikHotspotUserProfile[] = useMemo(
    () => profiles.data?.data.items ?? [],
    [profiles.data],
  );
  const activeRows = useMemo(
    () => active.data?.data.items ?? [],
    [active.data],
  );

  // ── Mutations ────────────────────────────────────────────────────
  const createServerMut = useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      mikrotikApi.createHotspotServer(controllerId, payload),
    onSuccess: () => {
      toast({ title: t('MikroTikHotspotTab.toasts.serverCreateStaged') });
      setServerFormOpen(false);
      queryClient.invalidateQueries({ queryKey: SERVERS_KEY(controllerId) });
    },
    onError: (err) =>
      toast({
        title: `${ctx}${t('MikroTikHotspotTab.toasts.serverCreateFailed')}`,
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const updateServerMut = useMutation({
    mutationFn: ({ id, payload }: { id: string; payload: Record<string, unknown> }) =>
      mikrotikApi.updateHotspotServer(controllerId, id, payload),
    onSuccess: () => {
      toast({ title: t('MikroTikHotspotTab.toasts.serverUpdateStaged') });
      setServerFormOpen(false);
      queryClient.invalidateQueries({ queryKey: SERVERS_KEY(controllerId) });
    },
    onError: (err) =>
      toast({
        title: `${ctx}${t('MikroTikHotspotTab.toasts.serverUpdateFailed')}`,
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const deleteServerMut = useMutation({
    mutationFn: (id: string) => mikrotikApi.deleteHotspotServer(controllerId, id),
    onSuccess: () => {
      toast({ title: t('MikroTikHotspotTab.toasts.serverDeleteStaged') });
      setDeleteTarget(null);
      queryClient.invalidateQueries({ queryKey: SERVERS_KEY(controllerId) });
    },
    onError: (err) =>
      toast({
        title: `${ctx}${t('MikroTikHotspotTab.toasts.serverDeleteFailed')}`,
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  // RouterOS creates a hotspot server switched off when the change does not say otherwise, so a server added here
  // starts off; this is the only way to switch it on (or off) from FreeSDN.
  const switchServerMut = useMutation({
    mutationFn: ({ id, on }: { id: string; on: boolean }) =>
      mikrotikApi.updateHotspotServer(controllerId, id, { disabled: on ? 'false' : 'true' }),
    onSuccess: (_data, { on }) => {
      toast({ title: t(on ? 'MikroTikHotspotTab.toasts.serverSwitchOnStaged' : 'MikroTikHotspotTab.toasts.serverSwitchOffStaged') });
      queryClient.invalidateQueries({ queryKey: SERVERS_KEY(controllerId) });
    },
    onError: (err) =>
      toast({
        title: `${ctx}${t('MikroTikHotspotTab.toasts.serverSwitchFailed')}`,
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const createProfileMut = useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      mikrotikApi.createHotspotUserProfile(controllerId, payload),
    onSuccess: () => {
      toast({ title: t('MikroTikHotspotTab.toasts.profileCreateStaged') });
      setProfileFormOpen(false);
      queryClient.invalidateQueries({ queryKey: PROFILES_KEY(controllerId) });
    },
    onError: (err) =>
      toast({
        title: `${ctx}${t('MikroTikHotspotTab.toasts.profileCreateFailed')}`,
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const updateProfileMut = useMutation({
    mutationFn: ({ id, payload }: { id: string; payload: Record<string, unknown> }) =>
      mikrotikApi.updateHotspotUserProfile(controllerId, id, payload),
    onSuccess: () => {
      toast({ title: t('MikroTikHotspotTab.toasts.profileUpdateStaged') });
      setProfileFormOpen(false);
      queryClient.invalidateQueries({ queryKey: PROFILES_KEY(controllerId) });
    },
    onError: (err) =>
      toast({
        title: `${ctx}${t('MikroTikHotspotTab.toasts.profileUpdateFailed')}`,
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const deleteProfileMut = useMutation({
    mutationFn: (id: string) => mikrotikApi.deleteHotspotUserProfile(controllerId, id),
    onSuccess: () => {
      toast({ title: t('MikroTikHotspotTab.toasts.profileDeleteStaged') });
      setDeleteTarget(null);
      queryClient.invalidateQueries({ queryKey: PROFILES_KEY(controllerId) });
    },
    onError: (err) =>
      toast({
        title: `${ctx}${t('MikroTikHotspotTab.toasts.profileDeleteFailed')}`,
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  // ── Form helpers ─────────────────────────────────────────────────
  function openNewServer() {
    setEditingServer(null);
    setServerForm(BLANK_SERVER);
    setServerFormOpen(true);
  }

  function openEditServer(row: MikroTikHotspotServer) {
    setEditingServer(row);
    setServerForm(serverFormOf(row));
    setServerFormOpen(true);
  }

  function submitServer() {
    const next = serverRos(serverForm);
    if (!next.name || !next.interface) return;

    if (editingServer) {
      const id = getRouterId(editingServer);
      if (!id) {
        toast({
          title: t('MikroTikHotspotTab.errors.cannotUpdateServerTitle'),
          description: t('MikroTikHotspotTab.errors.serverNoId'),
          variant: 'destructive',
        });
        return;
      }
      const edit = routerosEdit(next, serverRos(serverFormOf(editingServer)));
      if (!editToStage(edit, t, toast, () => setServerFormOpen(false))) return;
      updateServerMut.mutate({ id, payload: edit.payload });
    } else {
      createServerMut.mutate(givenFields(next));
    }
  }

  function openNewProfile() {
    setEditingProfile(null);
    setProfileForm(BLANK_PROFILE);
    setProfileFormOpen(true);
  }

  function openEditProfile(row: MikroTikHotspotUserProfile) {
    setEditingProfile(row);
    setProfileForm(profileFormOf(row));
    setProfileFormOpen(true);
  }

  function submitProfile() {
    const next = profileRos(profileForm);
    if (!next.name) return;

    if (editingProfile) {
      const id = getRouterId(editingProfile);
      if (!id) {
        toast({
          title: t('MikroTikHotspotTab.errors.cannotUpdateProfileTitle'),
          description: t('MikroTikHotspotTab.errors.profileNoId'),
          variant: 'destructive',
        });
        return;
      }
      const edit = routerosEdit(next, profileRos(profileFormOf(editingProfile)), PROFILE_CLEARABLE);
      if (!editToStage(edit, t, toast, () => setProfileFormOpen(false))) return;
      updateProfileMut.mutate({ id, payload: edit.payload });
    } else {
      createProfileMut.mutate(givenFields(next));
    }
  }

  function submitDelete() {
    if (!deleteTarget) return;
    const id = getRouterId(deleteTarget.row);
    if (!id) {
      toast({
        title: t('MikroTikHotspotTab.errors.cannotDeleteTitle'),
        description: t('MikroTikHotspotTab.errors.rowNoId'),
        variant: 'destructive',
      });
      return;
    }
    if (deleteTarget.kind === 'server') deleteServerMut.mutate(id);
    else deleteProfileMut.mutate(id);
  }

  const activeSteps = useRowSteps(activeRows);

  if (servers.isLoading && profiles.isLoading && active.isLoading) {
    return (
      <div className="flex items-center justify-center py-16 text-muted-foreground">
        <Loader2 className="h-5 w-5 animate-spin mr-2" />
        {t('MikroTikHotspotTab.loading')}
      </div>
    );
  }

  const deleteLabel = (() => {
    if (!deleteTarget) return '';
    if (deleteTarget.kind === 'server') {
      const row = deleteTarget.row as MikroTikHotspotServer;
      return t('MikroTikHotspotTab.deleteLabel.server', { name: asStr(row.name) });
    }
    const row = deleteTarget.row as MikroTikHotspotUserProfile;
    return t('MikroTikHotspotTab.deleteLabel.profile', { name: asStr(row.name) });
  })();

  const anyFetching = servers.isFetching || profiles.isFetching || active.isFetching;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-end">
        <Button
          variant="outline"
          size="sm"
          busy={anyFetching}
          onClick={() => {
            servers.refetch();
            profiles.refetch();
            active.refetch();
          }}
        >
          {anyFetching ? (
            <Loader2 className="h-4 w-4 animate-spin mr-1" />
          ) : (
            <RefreshCw className="h-4 w-4 mr-1" />
          )}
          {t('MikroTikHotspotTab.actions.refresh')}
        </Button>
      </div>

      {/* Servers */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle className="flex items-center gap-2">
                <Wifi className="h-4 w-4" /> {t('MikroTikHotspotTab.servers.title')}
              </CardTitle>
              <CardDescription>
                <code className="text-xs">/ip/hotspot</code> {t('MikroTikHotspotTab.servers.description')}
              </CardDescription>
            </div>
            <Button disabled={!mayWrite} size="sm" onClick={openNewServer}>
              <Plus className="h-4 w-4 mr-1" /> {t('MikroTikHotspotTab.actions.addServer')}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {servers.isError ? (
            <ErrorState
              message={getApiErrorMessage(servers.error, t('MikroTikHotspotTab.servers.loadError'))}
              onRetry={() => servers.refetch()}
            />
          ) : serverRows.length === 0 && !servers.isLoading ? (
            <EmptyState
              variant="compact"
              title={t('MikroTikHotspotTab.servers.emptyTitle')}
              description={t('MikroTikHotspotTab.servers.emptyDescription')}
              action={mayWrite ? { label: t('MikroTikHotspotTab.actions.addServer'), icon: Plus, onClick: openNewServer } : undefined}
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-muted-foreground">
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.name')}</th>
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.interface')}</th>
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.pool')}</th>
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.profile')}</th>
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.enabled')}</th>
                    <th className="px-3 py-2 font-medium text-right">{t('MikroTikHotspotTab.columns.actions')}</th>
                  </tr>
                </thead>
                <tbody>
                  {serverRows.map((row) => {
                    const id = getRouterId(row);
                    const enabled = !flagOn(row.disabled);
                    const serverLabel = asStr(row.name) !== '-' ? asStr(row.name) : id || t('MikroTikHotspotTab.fallback.server');
                    return (
                      <tr key={id || row.name || Math.random()} className="border-b last:border-0">
                        <td className="px-3 py-2 font-medium">{asStr(row.name)}</td>
                        <td className="px-3 py-2">{asStr(row.interface)}</td>
                        <td className="px-3 py-2">{asStr(row['address-pool'])}</td>
                        <td className="px-3 py-2">{asStr(row.profile)}</td>
                        <td className="px-3 py-2">
                          <Badge variant={enabled ? 'default' : 'secondary'}>
                            {enabled ? t('MikroTikHotspotTab.common.yes') : t('MikroTikHotspotTab.common.no')}
                          </Badge>
                        </td>
                        <td className="px-3 py-2 text-right">
                          <div className="flex items-center gap-1 justify-end">
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={!mayWrite || !id || switchServerMut.isPending}
                              aria-label={t(enabled ? 'MikroTikHotspotTab.aria.switchOffServer' : 'MikroTikHotspotTab.aria.switchOnServer', { name: serverLabel })}
                              title={t(enabled ? 'MikroTikHotspotTab.aria.switchOffServer' : 'MikroTikHotspotTab.aria.switchOnServer', { name: serverLabel })}
                              onClick={() => id && switchServerMut.mutate({ id, on: !enabled })}
                            >
                              {enabled
                                ? <PowerOff className="h-3.5 w-3.5" aria-hidden="true" />
                                : <Power className="h-3.5 w-3.5" aria-hidden="true" />}
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={!mayWrite || !id}
                              aria-label={t('MikroTikHotspotTab.aria.editServer', { name: serverLabel })} title={t('MikroTikHotspotTab.aria.editServer', { name: serverLabel })}
                              onClick={() => openEditServer(row)}
                            >
                              <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={!mayWrite || !id}
                              aria-label={t('MikroTikHotspotTab.aria.deleteServer', { name: serverLabel })} title={t('MikroTikHotspotTab.aria.deleteServer', { name: serverLabel })}
                              onClick={() => setDeleteTarget({ kind: 'server', row })}
                            >
                              <Trash2 className="h-3.5 w-3.5 text-destructive" aria-hidden="true" />
                            </Button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* User profiles */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle className="flex items-center gap-2">
                <Users className="h-4 w-4" /> {t('MikroTikHotspotTab.profiles.title')}
              </CardTitle>
              <CardDescription>
                <code className="text-xs">/ip/hotspot/user/profile</code> {t('MikroTikHotspotTab.profiles.description')}
              </CardDescription>
            </div>
            <Button disabled={!mayWrite} size="sm" onClick={openNewProfile}>
              <Plus className="h-4 w-4 mr-1" /> {t('MikroTikHotspotTab.actions.addProfile')}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {profiles.isError ? (
            <ErrorState
              message={getApiErrorMessage(profiles.error, t('MikroTikHotspotTab.profiles.loadError'))}
              onRetry={() => profiles.refetch()}
            />
          ) : profileRows.length === 0 && !profiles.isLoading ? (
            <EmptyState
              variant="compact"
              title={t('MikroTikHotspotTab.profiles.emptyTitle')}
              description={t('MikroTikHotspotTab.profiles.emptyDescription')}
              action={mayWrite ? { label: t('MikroTikHotspotTab.actions.addProfile'), icon: Plus, onClick: openNewProfile } : undefined}
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-muted-foreground">
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.name')}</th>
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.rateLimit')}</th>
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.sessionTimeout')}</th>
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.idleTimeout')}</th>
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.sharedUsers')}</th>
                    <th className="px-3 py-2 font-medium text-right">{t('MikroTikHotspotTab.columns.actions')}</th>
                  </tr>
                </thead>
                <tbody>
                  {profileRows.map((row) => {
                    const id = getRouterId(row);
                    const profileLabel = asStr(row.name) !== '-' ? asStr(row.name) : id || t('MikroTikHotspotTab.fallback.profile');
                    return (
                      <tr key={id || row.name || Math.random()} className="border-b last:border-0">
                        <td className="px-3 py-2 font-medium">
                          {asStr(row.name)}
                          {flagOn(row.default) && (
                            <Badge variant="secondary" className="ml-2">
                              {t('MikroTikHotspotTab.common.default')}
                            </Badge>
                          )}
                        </td>
                        <td className="px-3 py-2 font-mono text-xs">{asStr(row['rate-limit'])}</td>
                        <td className="px-3 py-2">{asStr(row['session-timeout'])}</td>
                        <td className="px-3 py-2">{asStr(row['idle-timeout'])}</td>
                        <td className="px-3 py-2">{asStr(row['shared-users'])}</td>
                        <td className="px-3 py-2 text-right">
                          <div className="flex items-center gap-1 justify-end">
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={!mayWrite || !id || flagOn(row.default)}
                              aria-label={t('MikroTikHotspotTab.aria.editProfile', { name: profileLabel })} title={t('MikroTikHotspotTab.aria.editProfile', { name: profileLabel })}
                              onClick={() => openEditProfile(row)}
                            >
                              <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={!mayWrite || !id || flagOn(row.default)}
                              aria-label={t('MikroTikHotspotTab.aria.deleteProfile', { name: profileLabel })} title={t('MikroTikHotspotTab.aria.deleteProfile', { name: profileLabel })}
                              onClick={() => setDeleteTarget({ kind: 'profile', row })}
                            >
                              <Trash2 className="h-3.5 w-3.5 text-destructive" aria-hidden="true" />
                            </Button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Active users (read-only + disconnect, disconnect deferred) */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2">
            <UserCheck className="h-4 w-4" /> {t('MikroTikHotspotTab.active.title')}
          </CardTitle>
          <CardDescription>
            <code className="text-xs">/ip/hotspot/active</code> {t('MikroTikHotspotTab.active.description')}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <ListCut list={active.data?.data} />
          {active.isError ? (
            <ErrorState
              message={getApiErrorMessage(active.error, t('MikroTikHotspotTab.active.loadError'))}
              onRetry={() => active.refetch()}
            />
          ) : activeRows.length === 0 && !active.isLoading ? (
            <EmptyState
              variant="compact"
              title={t('MikroTikHotspotTab.active.emptyTitle')}
              description={t('MikroTikHotspotTab.active.emptyDescription')}
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-muted-foreground">
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.user')}</th>
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.ip')}</th>
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.mac')}</th>
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.uptime')}</th>
                    <th className="px-3 py-2 font-medium">{t('MikroTikHotspotTab.columns.server')}</th>
                    <th className="px-3 py-2 font-medium text-right">{t('MikroTikHotspotTab.columns.actions')}</th>
                  </tr>
                </thead>
                <tbody>
                  {activeSteps.rows.map((row, idx) => {
                    const id = getRouterId(row) || String(idx);
                    return (
                      <tr key={id} className="border-b last:border-0">
                        <td className="px-3 py-2 font-medium">{asStr(row.user)}</td>
                        <td className="px-3 py-2 font-mono">{asStr(row.address)}</td>
                        <td className="px-3 py-2 font-mono text-xs">{asStr(row['mac-address'])}</td>
                        <td className="px-3 py-2">{formatDeviceSpan(row.uptime, 'second')}</td>
                        <td className="px-3 py-2">{asStr(row.server)}</td>
                        <td className="px-3 py-2 text-right">
                          <Button
                            variant="outline"
                            size="sm"
                            disabled
                            title={t('MikroTikHotspotTab.active.disconnectTooltip')}
                          >
                            {t('MikroTikHotspotTab.active.disconnect')}
                          </Button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
                <RowStepsFoot steps={activeSteps} />
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Server form dialog */}
      <Dialog open={serverFormOpen} onOpenChange={(o) => { if (!(createServerMut.isPending || updateServerMut.isPending)) setServerFormOpen(o); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {editingServer
                ? t('MikroTikHotspotTab.serverDialog.editTitle')
                : t('MikroTikHotspotTab.serverDialog.addTitle')}
            </DialogTitle>
            <DialogDescription>
              {t('MikroTikHotspotTab.serverDialog.description')}
              {!editingServer && <> {t('MikroTikHotspotTab.serverDialog.startsOff')}</>}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); submitServer(); }}>
          <div className="space-y-3">
            <div className="space-y-2">
              <Label htmlFor="mtk-hs-name">{t('MikroTikHotspotTab.fields.name')}</Label>
              <Input verbatim
                id="mtk-hs-name"
                value={serverForm.name}
                onChange={(e) => setServerForm((f) => ({ ...f, name: e.target.value }))}
                placeholder="guest-hotspot"
                autoFocus
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="mtk-hs-iface">{t('MikroTikHotspotTab.fields.interface')}</Label>
              <Input verbatim
                id="mtk-hs-iface"
                value={serverForm.iface}
                onChange={(e) => setServerForm((f) => ({ ...f, iface: e.target.value }))}
                placeholder="bridge-guest"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="mtk-hs-pool">{t('MikroTikHotspotTab.fields.addressPool')}</Label>
              <Input verbatim
                id="mtk-hs-pool"
                value={serverForm.pool}
                onChange={(e) => setServerForm((f) => ({ ...f, pool: e.target.value }))}
                placeholder="hs-pool"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="mtk-hs-profile">{t('MikroTikHotspotTab.fields.profile')}</Label>
              <Input verbatim
                id="mtk-hs-profile"
                value={serverForm.profile}
                onChange={(e) => setServerForm((f) => ({ ...f, profile: e.target.value }))}
                placeholder="default"
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setServerFormOpen(false)}>
              {t('MikroTikHotspotTab.actions.cancel')}
            </Button>
            <Button
              type="submit"
              disabled={
                createServerMut.isPending ||
                updateServerMut.isPending ||
                serverForm.name.trim().length === 0 ||
                serverForm.iface.trim().length === 0
              }
            >
              {(createServerMut.isPending || updateServerMut.isPending) && (
                <Loader2 className="h-4 w-4 animate-spin mr-1" />
              )}
              {editingServer
                ? t('MikroTikHotspotTab.actions.stageUpdate')
                : t('MikroTikHotspotTab.actions.stageCreate')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Profile form dialog */}
      <Dialog open={profileFormOpen} onOpenChange={(o) => { if (!(createProfileMut.isPending || updateProfileMut.isPending)) setProfileFormOpen(o); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {editingProfile
                ? t('MikroTikHotspotTab.profileDialog.editTitle')
                : t('MikroTikHotspotTab.profileDialog.addTitle')}
            </DialogTitle>
            <DialogDescription>
              {t('MikroTikHotspotTab.profileDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); submitProfile(); }}>
          <div className="space-y-3">
            <div className="space-y-2">
              <Label htmlFor="mtk-hp-name">{t('MikroTikHotspotTab.fields.name')}</Label>
              <Input verbatim
                id="mtk-hp-name"
                value={profileForm.name}
                onChange={(e) => setProfileForm((f) => ({ ...f, name: e.target.value }))}
                placeholder="guest-1m"
                autoFocus
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="mtk-hp-rate">{t('MikroTikHotspotTab.fields.rateLimit')}</Label>
              <Input verbatim
                id="mtk-hp-rate"
                value={profileForm.rateLimit}
                onChange={(e) =>
                  setProfileForm((f) => ({ ...f, rateLimit: e.target.value }))
                }
                placeholder="1M/2M"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="mtk-hp-session">{t('MikroTikHotspotTab.fields.sessionTimeout')}</Label>
              <Input verbatim
                id="mtk-hp-session"
                value={profileForm.sessionTimeout}
                onChange={(e) =>
                  setProfileForm((f) => ({ ...f, sessionTimeout: e.target.value }))
                }
                placeholder="1h"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="mtk-hp-idle">{t('MikroTikHotspotTab.fields.idleTimeout')}</Label>
              <Input verbatim
                id="mtk-hp-idle"
                value={profileForm.idleTimeout}
                onChange={(e) =>
                  setProfileForm((f) => ({ ...f, idleTimeout: e.target.value }))
                }
                placeholder="00:05:00"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="mtk-hp-shared">{t('MikroTikHotspotTab.fields.sharedUsers')}</Label>
              <Input inputMode="numeric" verbatim
                id="mtk-hp-shared"
                value={profileForm.sharedUsers}
                onChange={(e) =>
                  setProfileForm((f) => ({ ...f, sharedUsers: e.target.value }))
                }
                placeholder="1"
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setProfileFormOpen(false)}>
              {t('MikroTikHotspotTab.actions.cancel')}
            </Button>
            <Button
              type="submit"
              disabled={
                createProfileMut.isPending ||
                updateProfileMut.isPending ||
                profileForm.name.trim().length === 0
              }
            >
              {(createProfileMut.isPending || updateProfileMut.isPending) && (
                <Loader2 className="h-4 w-4 animate-spin mr-1" />
              )}
              {editingProfile
                ? t('MikroTikHotspotTab.actions.stageUpdate')
                : t('MikroTikHotspotTab.actions.stageCreate')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete confirmation */}
      <Dialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('MikroTikHotspotTab.deleteDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('MikroTikHotspotTab.deleteDialog.intro')}{' '}
              <span className="font-mono">{deleteLabel}</span>{t('MikroTikHotspotTab.deleteDialog.suffix')}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>
              {t('MikroTikHotspotTab.actions.cancel')}
            </Button>
            <Button
              variant="destructive"
              disabled={deleteServerMut.isPending || deleteProfileMut.isPending}
              onClick={submitDelete}
            >
              {(deleteServerMut.isPending || deleteProfileMut.isPending) && (
                <Loader2 className="h-4 w-4 animate-spin mr-1" />
              )}
              {t('MikroTikHotspotTab.actions.stageDelete')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
