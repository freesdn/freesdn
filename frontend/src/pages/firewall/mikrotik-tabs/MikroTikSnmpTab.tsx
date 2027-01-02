// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * MikroTikSnmpTab · SNMP server settings + trap-targets + SNMPv3 users.
 *
 * SECURITY: SNMPv3 passwords (auth + privacy) are write-only. They are
 * NEVER read back from the server, NEVER displayed in tables, NEVER
 * logged client-side. The create / update dialogs accept password
 * fields; we send them on submission and immediately clear local state.
 *
 * Three surfaces:
 *   - Card 1: SNMP server config (enabled, trap-community, contact,
 *     location) · single edit dialog that stages
 *     ``mikrotik.security.snmp.settings``.
 *   - Sub-table 1: Trap targets · one HOST per row. RouterOS stores
 *     ``trap-target`` as a comma-list on the ``/snmp`` singleton, so a
 *     target has no row id and no per-target community / version / port,
 *     those are singleton settings edited in the SNMP server card above.
 *     Add + delete only, via ``mikrotik.security.snmp.trap_target``.
 *   - Sub-table 2: SNMPv3 users (name / auth-protocol / priv-protocol) ·
 *     full CRUD via ``mikrotik.security.snmp.v3_user``. Password fields
 *     are write-only, the table never shows a password column.
 */
import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  KeyRound,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  Send,
  Shield,
  Trash2,
  User,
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
import { CheckedInput } from '@/components/ui/checked-input';
import { keepTyped } from '@/lib/keepTyped';
import { netProblem } from '@/lib/netInput';
import { givenFields, editToStage, routerosEdit } from './_shared/routerosEdit';
import { Label, RequiredMark } from '@/components/ui/label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { useToast } from '@/hooks/use-toast';
import { useRowButtonName } from '../rowButtonName';
import {
  getApiErrorMessage,
  mikrotikApi,
  type MikroTikSnmpTrapTarget,
  type MikroTikSnmpV3User,
} from '@/lib/api';
import { Checkbox } from '@/components/ui/checkbox';
import { flagOn } from '@/lib/vendorFlag';

import { pollUntilFinal } from '@/lib/api/liveRead';
export interface MikroTikSnmpTabProps {
  controllerId: string;
  isActive: boolean;
}

const SETTINGS_KEY = (cid: string) => ['mikrotik', cid, 'snmp-settings'];
const TRAPS_KEY = (cid: string) => ['mikrotik', cid, 'snmp-traps'];
const V3_USERS_KEY = (cid: string) => ['mikrotik', cid, 'snmp-v3-users'];

const AUTH_PROTOCOLS = ['MD5', 'SHA1', 'SHA256', 'SHA512'];
const ENCRYPTION_PROTOCOLS = ['DES', 'AES', 'AES-192', 'AES-256'];
/** A user the router only authenticates. The server gives a user encryption when it gets a privacy password. */
const NO_ENCRYPTION = 'none';

type SettingsForm = {
  enabled: boolean;
  trapCommunity: string;
  contact: string;
  location: string;
};

type TrapForm = {
  host: string;
};

type V3UserForm = {
  name: string;
  authProtocol: string;
  authPassword: string;
  encryptionProtocol: string;
  privacyPassword: string;
  addresses: string;
  comment: string;
};

const BLANK_SETTINGS: SettingsForm = {
  enabled: false,
  trapCommunity: '',
  contact: '',
  location: '',
};

const BLANK_TRAP: TrapForm = {
  host: '',
};

const BLANK_V3_USER: V3UserForm = {
  name: '',
  authProtocol: 'SHA1',
  authPassword: '',
  encryptionProtocol: 'AES',
  privacyPassword: '',
  addresses: '',
  comment: '',
};

function v3UserFormOf(user: MikroTikSnmpV3User): V3UserForm {
  const text = (value: unknown) => (asStr(value) === '-' ? '' : asStr(value));
  return {
    name: text(user.name),
    authProtocol: text(user['auth-protocol']),
    encryptionProtocol: text(user['encryption-protocol']) || NO_ENCRYPTION,
    addresses: text(user.addresses),
    comment: text(user.comment),
    // Write-only: never filled from server data.
    authPassword: '',
    privacyPassword: '',
  };
}

/** The user as the router stores it, without the passwords. */
function serverV3User(form: V3UserForm): Record<string, string> {
  return {
    'authentication-protocol': form.authProtocol,
    'encryption-protocol': form.encryptionProtocol === NO_ENCRYPTION ? '' : form.encryptionProtocol,
    addresses: form.addresses.trim(),
    comment: form.comment.trim(),
  };
}

function asStr(value: unknown): string {
  if (value === undefined || value === null) return '-';
  if (typeof value === 'string') return value || '-';
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return '-';
}

export function MikroTikSnmpTab({
  controllerId,
  isActive,
}: MikroTikSnmpTabProps) {
  const { t } = useTranslation('firewall');
  const named = useRowButtonName();
  // The server's own rule for a change here (adapter_mikrotik_security.py).
  const mayWrite = useMayWrite('controller:write');
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [settingsDialogOpen, setSettingsDialogOpen] = useState(false);
  const [settingsForm, setSettingsForm] = useState<SettingsForm>(BLANK_SETTINGS);

  const [trapDialogOpen, setTrapDialogOpen] = useState(false);
  const [trapForm, setTrapForm] = useState<TrapForm>(BLANK_TRAP);
  const [trapDeleteTarget, setTrapDeleteTarget] =
    useState<MikroTikSnmpTrapTarget | null>(null);

  const [v3UserDialogOpen, setV3UserDialogOpen] = useState(false);
  const [editingV3User, setEditingV3User] = useState<MikroTikSnmpV3User | null>(
    null,
  );
  const [v3UserForm, setV3UserForm] = useState<V3UserForm>(BLANK_V3_USER);
  const [v3UserDeleteTarget, setV3UserDeleteTarget] =
    useState<MikroTikSnmpV3User | null>(null);

  const trapsQuery = useQuery({
    queryKey: TRAPS_KEY(controllerId),
    queryFn: () => mikrotikApi.getSnmpTrapTargets(controllerId),
    enabled: !!controllerId && isActive,
    refetchInterval: pollUntilFinal(60_000),
  });

  // The dialog edits what the router has: it reads /snmp when it opens and fills the form from it. Until 2026-12-08
  // it opened blank, so a save turned SNMP off unless "Enable" was ticked again, and an emptied contact or location
  // was left out, keeping the old value while the dialog said it was saved. The card shows the same read, so it runs
  // with the tab; it does not repeat behind an open dialog, whose form it fills.
  const settingsQuery = useQuery({
    queryKey: SETTINGS_KEY(controllerId),
    queryFn: () => mikrotikApi.getSnmpSettings(controllerId),
    enabled: !!controllerId && (isActive || settingsDialogOpen),
    refetchInterval: settingsDialogOpen ? false : pollUntilFinal(60_000),
  });
  const currentSettings = settingsQuery.data?.data?.item;

  const v3UsersQuery = useQuery({
    queryKey: V3_USERS_KEY(controllerId),
    queryFn: () => mikrotikApi.getSnmpV3Users(controllerId),
    enabled: !!controllerId && isActive,
    refetchInterval: pollUntilFinal(60_000),
  });

  // Backend returns a bare trap-target array (not an {items} envelope).
  const traps = trapsQuery.data?.data ?? [];
  // Backend returns a bare SNMPv3-user array (not an {items} envelope).
  const v3Users = v3UsersQuery.data?.data ?? [];

  const settingsFilled = useRef<SettingsForm | null>(null);
  useEffect(() => {
    if (!settingsDialogOpen) settingsFilled.current = null;
    if (!settingsDialogOpen || !currentSettings) return;
    const text = (key: string) => (typeof currentSettings[key] === 'string' ? (currentSettings[key] as string) : '');
    const read = {
      enabled: flagOn(currentSettings.enabled),
      // The server sends *** for it, never the community itself.
      trapCommunity: '',
      contact: text('contact'),
      location: text('location'),
    };
    const filled = settingsFilled.current;
    settingsFilled.current = read;
    setSettingsForm((form) => keepTyped(form, filled, read));
  }, [settingsDialogOpen, currentSettings]);

  // Reset the trap form whenever the dialog opens.
  useEffect(() => {
    if (trapDialogOpen) setTrapForm(BLANK_TRAP);
  }, [trapDialogOpen]);

  // Seed the v3-user form whenever the dialog opens. PASSWORDS ARE
  // NEVER POPULATED ON EDIT, they're write-only and we cannot read
  // them back, so the operator must re-enter them only if rotating.
  useEffect(() => {
    if (v3UserDialogOpen && editingV3User) {
      setV3UserForm(v3UserFormOf(editingV3User));
    } else if (v3UserDialogOpen && !editingV3User) {
      setV3UserForm(BLANK_V3_USER);
    }
  }, [v3UserDialogOpen, editingV3User]);

  const settingsMut = useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      mikrotikApi.updateSnmpSettings(controllerId, payload),
    onSuccess: () => {
      toast({ title: t('MikroTikSnmpTab.toasts.settingsStaged') });
      setSettingsDialogOpen(false);
      queryClient.invalidateQueries({ queryKey: SETTINGS_KEY(controllerId) });
    },
    onError: (err) =>
      toast({
        title: t('MikroTikSnmpTab.toasts.settingsFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const trapSaveMut = useMutation({
    mutationFn: (host: string) => mikrotikApi.addSnmpTrapTarget(controllerId, host),
    onSuccess: () => {
      toast({ title: t('MikroTikSnmpTab.toasts.trapStaged') });
      setTrapDialogOpen(false);
      queryClient.invalidateQueries({ queryKey: TRAPS_KEY(controllerId) });
    },
    onError: (err) =>
      toast({
        title: t('MikroTikSnmpTab.toasts.trapFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const trapDeleteMut = useMutation({
    // Keyed by host: the applier removes the host from the comma-list.
    mutationFn: (host: string) =>
      mikrotikApi.removeSnmpTrapTarget(controllerId, host),
    onSuccess: () => {
      toast({ title: t('MikroTikSnmpTab.toasts.trapDeleteStaged') });
      setTrapDeleteTarget(null);
      queryClient.invalidateQueries({ queryKey: TRAPS_KEY(controllerId) });
    },
    onError: (err) =>
      toast({
        title: t('MikroTikSnmpTab.toasts.deleteFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const v3SaveMut = useMutation({
    mutationFn: (vars: { id: string | null; payload: Record<string, unknown> }) =>
      vars.id
        ? mikrotikApi.updateSnmpV3User(controllerId, vars.id, vars.payload)
        : mikrotikApi.addSnmpV3User(controllerId, vars.payload),
    onSuccess: () => {
      // Clear password fields immediately on success, defense in depth.
      setV3UserForm((f) => ({ ...f, authPassword: '', privacyPassword: '' }));
      toast({ title: t('MikroTikSnmpTab.toasts.v3UserStaged') });
      setV3UserDialogOpen(false);
      setEditingV3User(null);
      queryClient.invalidateQueries({ queryKey: V3_USERS_KEY(controllerId) });
    },
    onError: (err) => {
      // Clear passwords on error too, never let them linger in state.
      setV3UserForm((f) => ({ ...f, authPassword: '', privacyPassword: '' }));
      toast({
        title: t('MikroTikSnmpTab.toasts.v3UserFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const v3DeleteMut = useMutation({
    mutationFn: (id: string) =>
      mikrotikApi.deleteSnmpV3User(controllerId, id),
    onSuccess: () => {
      toast({ title: t('MikroTikSnmpTab.toasts.v3UserDeleteStaged') });
      setV3UserDeleteTarget(null);
      queryClient.invalidateQueries({ queryKey: V3_USERS_KEY(controllerId) });
    },
    onError: (err) =>
      toast({
        title: t('MikroTikSnmpTab.toasts.deleteFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  function submitSettings() {
    if (!currentSettings) return;
    const was = (key: string) => (typeof currentSettings[key] === 'string' ? (currentSettings[key] as string) : '');
    const payload: Record<string, unknown> = {
      enabled: settingsForm.enabled ? 'yes' : 'no',
    };
    // The trap community names a community, so an empty box leaves it as it is.
    const community = settingsForm.trapCommunity.trim();
    if (community) payload['trap-community'] = community;
    // An emptied contact or location is sent empty, which clears it on the router (recorded on RouterOS 7.25).
    for (const key of ['contact', 'location'] as const) {
      const value = settingsForm[key].trim();
      if (value !== was(key)) payload[key] = value;
    }
    settingsMut.mutate(payload);
  }

  function submitTrap() {
    trapSaveMut.mutate(trapForm.host.trim());
  }

  // Encryption the router does not have for this user yet starts with its password.
  const newEncryption =
    v3UserForm.encryptionProtocol !== NO_ENCRYPTION &&
    (!editingV3User || v3UserFormOf(editingV3User).encryptionProtocol === NO_ENCRYPTION);
  const v3PasswordMissing =
    (!editingV3User && !v3UserForm.authPassword) || (newEncryption && !v3UserForm.privacyPassword);

  // An empty box would have to mean "every address", so the operator writes that out.
  const addressesEmptied =
    !!editingV3User && !!v3UserFormOf(editingV3User).addresses && !v3UserForm.addresses.trim();

  function submitV3User() {
    const passwords: Record<string, string> = {};
    if (v3UserForm.authPassword) passwords['authentication-password'] = v3UserForm.authPassword;
    if (v3UserForm.privacyPassword && v3UserForm.encryptionProtocol !== NO_ENCRYPTION) {
      passwords['encryption-password'] = v3UserForm.privacyPassword;
    }
    if (!editingV3User) {
      v3SaveMut.mutate({
        id: null,
        payload: { name: v3UserForm.name.trim(), ...givenFields(serverV3User(v3UserForm)), ...passwords },
      });
      return;
    }
    const edit = routerosEdit(serverV3User(v3UserForm), serverV3User(v3UserFormOf(editingV3User)));
    Object.assign(edit.payload, passwords);
    const close = () => {
      setV3UserDialogOpen(false);
      setEditingV3User(null);
    };
    if (editToStage(edit, t, toast, close)) {
      v3SaveMut.mutate({ id: editingV3User['.id'] ?? null, payload: edit.payload });
    }
  }

  if (trapsQuery.isLoading && v3UsersQuery.isLoading) {
    return (
      <div className="flex items-center justify-center py-16 text-muted-foreground">
        <Loader2 className="h-5 w-5 animate-spin mr-2" />
        {t('MikroTikSnmpTab.loading')}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-end">
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            trapsQuery.refetch();
            v3UsersQuery.refetch();
          }}
        >
          <RefreshCw className="h-4 w-4 mr-1" /> {t('MikroTikSnmpTab.actions.refresh')}
        </Button>
      </div>

      {/* Card 1: SNMP server config */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle className="flex items-center gap-2">
                <Activity className="h-4 w-4" /> {t('MikroTikSnmpTab.server.title')}
              </CardTitle>
              <CardDescription>
                {t('MikroTikSnmpTab.server.description')}
              </CardDescription>
            </div>
            <Button
              disabled={!mayWrite}
              size="sm"
              variant="outline"
              onClick={() => {
                // The dialog edits what the router has now, not what the card read up to a minute ago.
                void queryClient.resetQueries({ queryKey: SETTINGS_KEY(controllerId) });
                setSettingsDialogOpen(true);
              }}
            >
              <Pencil className="h-4 w-4 mr-1" aria-hidden="true" /> {t('MikroTikSnmpTab.actions.editSettings')}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {settingsQuery.isError ? (
            <ErrorState
              variant="compact"
              message={getApiErrorMessage(settingsQuery.error, t('MikroTikSnmpTab.settingsDialog.loadError'))}
              onRetry={() => settingsQuery.refetch()}
            />
          ) : !currentSettings ? (
            <p className="text-sm text-muted-foreground">
              {settingsQuery.isFetching ? t('MikroTikSnmpTab.server.checking') : t('MikroTikSnmpTab.server.unknown')}
            </p>
          ) : (
            <dl className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-sm">
              <div>
                <dt className="text-muted-foreground">{t('MikroTikSnmpTab.server.state')}</dt>
                <dd>
                  {currentSettings.enabled === undefined || currentSettings.enabled === null ? '-' : (
                    <Badge variant={flagOn(currentSettings.enabled) ? 'default' : 'secondary'}>
                      {flagOn(currentSettings.enabled) ? t('MikroTikSnmpTab.server.on') : t('MikroTikSnmpTab.server.off')}
                    </Badge>
                  )}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">{t('MikroTikSnmpTab.settingsDialog.contact')}</dt>
                <dd className="break-words">{asStr(currentSettings.contact)}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">{t('MikroTikSnmpTab.settingsDialog.location')}</dt>
                <dd className="break-words">{asStr(currentSettings.location)}</dd>
              </div>
            </dl>
          )}
        </CardContent>
      </Card>

      {/* Sub-table 1: Trap targets */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle className="flex items-center gap-2">
                <Send className="h-4 w-4" /> {t('MikroTikSnmpTab.traps.title')}
              </CardTitle>
              <CardDescription>
                {t('MikroTikSnmpTab.traps.description')}
              </CardDescription>
            </div>
            <Button disabled={!mayWrite} size="sm" onClick={() => setTrapDialogOpen(true)}>
              <Plus className="h-4 w-4 mr-1" /> {t('MikroTikSnmpTab.actions.addTrap')}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {trapsQuery.isError ? (
            <ErrorState
              message={getApiErrorMessage(
                trapsQuery.error,
                t('MikroTikSnmpTab.traps.loadError'),
              )}
              onRetry={() => trapsQuery.refetch()}
            />
          ) : traps.length === 0 ? (
            <EmptyState
              variant="compact"
              title={t('MikroTikSnmpTab.traps.empty.title')}
              description={t('MikroTikSnmpTab.traps.empty.description')}
            />
          ) : (
            <div className="border rounded-md overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('MikroTikSnmpTab.traps.columns.host')}</TableHead>
                    <TableHead className="text-right">{t('MikroTikSnmpTab.traps.columns.actions')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {traps.map((trap: MikroTikSnmpTrapTarget) => (
                    <TableRow key={trap.host}>
                      <TableCell className="font-mono text-xs">
                        {asStr(trap.host)}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          disabled={!mayWrite}
                          size="sm"
                          variant="destructive"
                          onClick={() => setTrapDeleteTarget(trap)}
                          {...named(t('MikroTikSnmpTab.actions.delete'), asStr(trap.host))}
                        >
                          <Trash2 className="h-3 w-3 mr-1" aria-hidden="true" />
                          {t('MikroTikSnmpTab.actions.delete')}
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

      {/* Sub-table 2: SNMPv3 users */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle className="flex items-center gap-2">
                <User className="h-4 w-4" /> {t('MikroTikSnmpTab.v3Users.title')}
              </CardTitle>
              <CardDescription>
                {t('MikroTikSnmpTab.v3Users.description')}
              </CardDescription>
            </div>
            <Button
              disabled={!mayWrite}
              size="sm"
              onClick={() => {
                setEditingV3User(null);
                setV3UserDialogOpen(true);
              }}
            >
              <Plus className="h-4 w-4 mr-1" /> {t('MikroTikSnmpTab.actions.addV3User')}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {v3UsersQuery.isError ? (
            <ErrorState
              message={getApiErrorMessage(
                v3UsersQuery.error,
                t('MikroTikSnmpTab.v3Users.loadError'),
              )}
              onRetry={() => v3UsersQuery.refetch()}
            />
          ) : v3Users.length === 0 ? (
            <EmptyState
              variant="compact"
              title={t('MikroTikSnmpTab.v3Users.empty.title')}
              description={t('MikroTikSnmpTab.v3Users.empty.description')}
            />
          ) : (
            <div className="border rounded-md overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('MikroTikSnmpTab.v3Users.columns.name')}</TableHead>
                    <TableHead>{t('MikroTikSnmpTab.v3Users.columns.authProtocol')}</TableHead>
                    <TableHead>{t('MikroTikSnmpTab.v3Users.columns.encryptionProtocol')}</TableHead>
                    <TableHead>{t('MikroTikSnmpTab.v3Users.columns.addresses')}</TableHead>
                    <TableHead className="text-right">{t('MikroTikSnmpTab.traps.columns.actions')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {v3Users.map((u: MikroTikSnmpV3User) => (
                    <TableRow key={u['.id'] ?? asStr(u.name)}>
                      <TableCell className="font-mono text-xs">
                        {asStr(u.name)}
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary">
                          {asStr(u['auth-protocol'])}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary">
                          {asStr(u['encryption-protocol'])}
                        </Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {asStr(u.addresses)}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1">
                          <Button
                            disabled={!mayWrite}
                            size="sm"
                            variant="outline"
                            {...named(t('MikroTikSnmpTab.actions.edit'), asStr(u.name))}
                            onClick={() => {
                              setEditingV3User(u);
                              setV3UserDialogOpen(true);
                            }}
                          >
                            <Pencil className="h-3 w-3 mr-1" aria-hidden="true" />
                            {t('MikroTikSnmpTab.actions.edit')}
                          </Button>
                          <Button
                            disabled={!mayWrite}
                            size="sm"
                            variant="destructive"
                            onClick={() => setV3UserDeleteTarget(u)}
                            {...named(t('MikroTikSnmpTab.actions.delete'), asStr(u.name))}
                          >
                            <Trash2 className="h-3 w-3 mr-1" aria-hidden="true" />
                            {t('MikroTikSnmpTab.actions.delete')}
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* SNMP settings dialog */}
      <Dialog
        open={settingsDialogOpen}
        onOpenChange={(open) => {
          if (!open) setSettingsDialogOpen(false);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('MikroTikSnmpTab.settingsDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('MikroTikSnmpTab.settingsDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); submitSettings(); }}>
          {settingsQuery.isError ? (
            <ErrorState
              message={getApiErrorMessage(settingsQuery.error, t('MikroTikSnmpTab.settingsDialog.loadError'))}
              onRetry={() => settingsQuery.refetch()}
            />
          ) : !currentSettings ? (
            <div className="flex items-center gap-2 py-6 text-sm text-muted-foreground">
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              {t('MikroTikSnmpTab.settingsDialog.loading')}
            </div>
          ) : (
          <div className="space-y-3">
            <label className="flex items-center gap-2 text-sm">
              <Checkbox
                checked={settingsForm.enabled}
                onCheckedChange={(v) =>
                  setSettingsForm((f) => ({ ...f, enabled: v === true }))
                }
              />
              {t('MikroTikSnmpTab.settingsDialog.enable')}
            </label>
            <div className="space-y-2">
              <Label htmlFor="mtk-snmp-trap-community">
                {t('MikroTikSnmpTab.settingsDialog.trapCommunity')}
              </Label>
              <Input verbatim
                id="mtk-snmp-trap-community"
                value={settingsForm.trapCommunity}
                onChange={(e) =>
                  setSettingsForm((f) => ({
                    ...f,
                    trapCommunity: e.target.value,
                  }))
                }
                placeholder={currentSettings?.['trap-community'] ? t('MikroTikSnmpTab.v3Dialog.passwordKeepPlaceholder') : 'public'}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="mtk-snmp-contact">{t('MikroTikSnmpTab.settingsDialog.contact')}</Label>
              <Input
                id="mtk-snmp-contact"
                value={settingsForm.contact}
                onChange={(e) =>
                  setSettingsForm((f) => ({ ...f, contact: e.target.value }))
                }
                placeholder="netops@example.com"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="mtk-snmp-location">{t('MikroTikSnmpTab.settingsDialog.location')}</Label>
              <Input
                id="mtk-snmp-location"
                value={settingsForm.location}
                onChange={(e) =>
                  setSettingsForm((f) => ({ ...f, location: e.target.value }))
                }
                placeholder={t('MikroTikSnmpTab.settingsDialog.locationPlaceholder')}
              />
            </div>
          </div>
          )}
          <DialogFooter>
            <Button type="button"
              variant="outline"
              onClick={() => setSettingsDialogOpen(false)}
            >
              {t('MikroTikSnmpTab.actions.cancel')}
            </Button>
            <Button type="submit" disabled={settingsMut.isPending || !currentSettings}>
              {settingsMut.isPending && (
                <Loader2 className="h-4 w-4 animate-spin mr-1" />
              )}
              {t('MikroTikSnmpTab.actions.stageUpdate')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Trap target dialog · one host, RouterOS has no per-target row */}
      <Dialog
        open={trapDialogOpen}
        onOpenChange={(open) => {
          if (!open) setTrapDialogOpen(false);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('MikroTikSnmpTab.trapDialog.addTitle')}</DialogTitle>
            <DialogDescription>
              {t('MikroTikSnmpTab.trapDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); submitTrap(); }}>
          <div className="space-y-3">
            <div className="space-y-2">
              <Label htmlFor="mtk-trap-host">{t('MikroTikSnmpTab.trapDialog.host')}<RequiredMark /></Label>
              <CheckedInput required check="address"
                id="mtk-trap-host"
                value={trapForm.host}
                onChange={(e) =>
                  setTrapForm((f) => ({ ...f, host: e.target.value }))
                }
                placeholder="10.0.0.1"
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setTrapDialogOpen(false)}>
              {t('MikroTikSnmpTab.actions.cancel')}
            </Button>
            <Button
              type="submit"
              disabled={!trapForm.host.trim() || netProblem('address', trapForm.host) || trapSaveMut.isPending}
            >
              {trapSaveMut.isPending && (
                <Loader2 className="h-4 w-4 animate-spin mr-1" />
              )}
              {t('MikroTikSnmpTab.actions.stageCreate')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Trap delete confirmation */}
      <Dialog
        open={trapDeleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) setTrapDeleteTarget(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('MikroTikSnmpTab.trapDelete.title')}</DialogTitle>
            <DialogDescription>
              {t('MikroTikSnmpTab.trapDelete.confirmPrefix')}{' '}
              <span className="font-mono">
                {trapDeleteTarget ? asStr(trapDeleteTarget.host) : ''}
              </span>
              {t('MikroTikSnmpTab.trapDelete.confirmSuffix')}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => setTrapDeleteTarget(null)}
            >
              {t('MikroTikSnmpTab.actions.cancel')}
            </Button>
            <Button
              variant="destructive"
              onClick={() =>
                trapDeleteTarget && trapDeleteMut.mutate(trapDeleteTarget.host)
              }
              disabled={trapDeleteMut.isPending}
            >
              {trapDeleteMut.isPending && (
                <Loader2 className="h-4 w-4 animate-spin mr-1" />
              )}
              {t('MikroTikSnmpTab.actions.stageDelete')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* SNMPv3 user dialog · passwords are write-only */}
      <Dialog
        open={v3UserDialogOpen}
        onOpenChange={(open) => {
          if (!open) {
            setV3UserDialogOpen(false);
            setEditingV3User(null);
            // Always clear password fields on close, defense in depth.
            setV3UserForm((f) => ({
              ...f,
              authPassword: '',
              privacyPassword: '',
            }));
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <KeyRound className="h-4 w-4" />
              {editingV3User
                ? t('MikroTikSnmpTab.v3Dialog.editTitle')
                : t('MikroTikSnmpTab.v3Dialog.addTitle')}
            </DialogTitle>
            <DialogDescription>
              {t('MikroTikSnmpTab.v3Dialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); submitV3User(); }}>
          <div className="space-y-3">
            <div className="space-y-2">
              <Label htmlFor="mtk-v3-name">{t('MikroTikSnmpTab.v3Dialog.name')}<RequiredMark /></Label>
              <Input required verbatim
                id="mtk-v3-name"
                value={v3UserForm.name}
                onChange={(e) =>
                  setV3UserForm((f) => ({ ...f, name: e.target.value }))
                }
                placeholder="monitor"
                disabled={!!editingV3User}
              />
            </div>
            <div className="grid grid-cols-2 gap-x-3">
              <div className="field-cell gap-y-2">
                <Label htmlFor="mtk-v3-auth-proto">{t('MikroTikSnmpTab.v3Dialog.authProtocol')}</Label>
                <Select
                  value={v3UserForm.authProtocol}
                  onValueChange={(v) =>
                    setV3UserForm((f) => ({ ...f, authProtocol: v }))
                  }
                >
                  <SelectTrigger id="mtk-v3-auth-proto">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {AUTH_PROTOCOLS.map((p) => (
                      <SelectItem key={p} value={p}>
                        {p}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="field-cell gap-y-2">
                <Label htmlFor="mtk-v3-enc-proto">{t('MikroTikSnmpTab.v3Dialog.encryptionProtocol')}</Label>
                <Select
                  value={v3UserForm.encryptionProtocol}
                  onValueChange={(v) =>
                    setV3UserForm((f) => ({ ...f, encryptionProtocol: v }))
                  }
                >
                  <SelectTrigger id="mtk-v3-enc-proto">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {(!editingV3User || v3UserFormOf(editingV3User).encryptionProtocol === NO_ENCRYPTION) && (
                      <SelectItem value={NO_ENCRYPTION}>{t('MikroTikSnmpTab.v3Dialog.noEncryption')}</SelectItem>
                    )}
                    {ENCRYPTION_PROTOCOLS.map((p) => (
                      <SelectItem key={p} value={p}>
                        {p}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-2">
              <Label htmlFor="mtk-v3-auth-pwd">{t('MikroTikSnmpTab.v3Dialog.authPassword')}{!editingV3User && <RequiredMark />}</Label>
              <Input
                required={!editingV3User}
                id="mtk-v3-auth-pwd"
                type="password"
                autoComplete="new-password"
                value={v3UserForm.authPassword}
                onChange={(e) =>
                  setV3UserForm((f) => ({
                    ...f,
                    authPassword: e.target.value,
                  }))
                }
                placeholder={
                  editingV3User
                    ? t('MikroTikSnmpTab.v3Dialog.passwordKeepPlaceholder')
                    : t('MikroTikSnmpTab.v3Dialog.passwordMinPlaceholder')
                }
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="mtk-v3-priv-pwd">{t('MikroTikSnmpTab.v3Dialog.privacyPassword')}{newEncryption && <RequiredMark />}</Label>
              <Input
                required={newEncryption}
                disabled={v3UserForm.encryptionProtocol === NO_ENCRYPTION}
                id="mtk-v3-priv-pwd"
                type="password"
                autoComplete="new-password"
                value={v3UserForm.privacyPassword}
                onChange={(e) =>
                  setV3UserForm((f) => ({
                    ...f,
                    privacyPassword: e.target.value,
                  }))
                }
                placeholder={
                  editingV3User && !newEncryption
                    ? t('MikroTikSnmpTab.v3Dialog.passwordKeepPlaceholder')
                    : t('MikroTikSnmpTab.v3Dialog.passwordMinPlaceholder')
                }
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="mtk-v3-addresses">{t('MikroTikSnmpTab.v3Dialog.allowedAddresses')}</Label>
              <CheckedInput check="addressList"
                id="mtk-v3-addresses"
                value={v3UserForm.addresses}
                onChange={(e) =>
                  setV3UserForm((f) => ({ ...f, addresses: e.target.value }))
                }
                placeholder="0.0.0.0/0"
                aria-describedby={addressesEmptied ? 'mtk-v3-addresses-hint' : undefined}
              />
              {addressesEmptied && (
                <p id="mtk-v3-addresses-hint" className="text-xs text-warning">
                  {t('MikroTikSnmpTab.v3Dialog.addressesEmptied')}
                </p>
              )}
            </div>
            <div className="space-y-2">
              <Label htmlFor="mtk-v3-comment">{t('MikroTikSnmpTab.v3Dialog.comment')}</Label>
              <Input
                id="mtk-v3-comment"
                value={v3UserForm.comment}
                onChange={(e) =>
                  setV3UserForm((f) => ({ ...f, comment: e.target.value }))
                }
                placeholder={t('MikroTikSnmpTab.v3Dialog.commentPlaceholder')}
              />
            </div>
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <Shield className="h-3 w-3 shrink-0" aria-hidden="true" />
              {t('MikroTikSnmpTab.v3Dialog.securityNote')}
            </div>
          </div>
          <DialogFooter>
            <Button type="button"
              variant="outline"
              onClick={() => {
                setV3UserDialogOpen(false);
                setEditingV3User(null);
              }}
            >
              {t('MikroTikSnmpTab.actions.cancel')}
            </Button>
            <Button
              type="submit"
              disabled={!v3UserForm.name.trim() || v3PasswordMissing || addressesEmptied || netProblem('addressList', v3UserForm.addresses) || v3SaveMut.isPending}
            >
              {v3SaveMut.isPending && (
                <Loader2 className="h-4 w-4 animate-spin mr-1" />
              )}
              {editingV3User
                ? t('MikroTikSnmpTab.actions.stageUpdate')
                : t('MikroTikSnmpTab.actions.stageCreate')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* SNMPv3 user delete confirmation */}
      <Dialog
        open={v3UserDeleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) setV3UserDeleteTarget(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('MikroTikSnmpTab.v3Delete.title')}</DialogTitle>
            <DialogDescription>
              {t('MikroTikSnmpTab.v3Delete.confirmPrefix')}{' '}
              <span className="font-mono">
                {v3UserDeleteTarget ? asStr(v3UserDeleteTarget.name) : ''}
              </span>
              {t('MikroTikSnmpTab.v3Delete.confirmSuffix')}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => setV3UserDeleteTarget(null)}
            >
              {t('MikroTikSnmpTab.actions.cancel')}
            </Button>
            <Button
              variant="destructive"
              onClick={() =>
                v3UserDeleteTarget?.['.id'] &&
                v3DeleteMut.mutate(v3UserDeleteTarget['.id'])
              }
              disabled={v3DeleteMut.isPending}
            >
              {v3DeleteMut.isPending && (
                <Loader2 className="h-4 w-4 animate-spin mr-1" />
              )}
              {t('MikroTikSnmpTab.actions.stageDelete')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
