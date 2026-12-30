// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * CameraAccessPanel · Per-camera RBAC management
 *
 * Enterprise camera permission management:
 *  - View/grant/revoke per-camera access to specific users
 *  - A grant works within the user's role. The backend checks it for live view, playback, the PTZ pad and export;
 *    `configure` only for a user's automations. Camera settings and patrols check the role alone.
 *  - Three access levels: viewer, operator, full
 *  - Granular capability flags (live, playback, PTZ, export, configure)
 *  - Time-limited access grants (contractor scenarios)
 *  - Group-based grants (assign access via camera groups)
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { cameraAccessApi } from '@/lib/api';
import type { CameraAccessGrant, CameraAccessPerson } from '@/lib/api/cameras';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { IntegerInput } from '@/components/ui/integer-input';
import { Label } from '@/components/ui/label';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import {
  Shield,
  UserPlus,
  Trash2,
  Eye,
  Video,
  Move,
  Download,
  Settings,
  Clock,
  AlertTriangle,
  Loader2,
  X,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { formatDateTime } from '@/lib/formatLocale';
import { getApiErrorMessage } from '@/lib/api/errors';
import { humanizeValue } from '@/lib/statusText';
import { readAllPages } from '@/lib/api/readAllPages';
import { FailedRead } from '@/components/ui/empty-state';
import { useMayWrite } from '@/components/auth/writeAccess';

/** The most people the server sends in one page (cameras/api.py). */
const PEOPLE_PAGE = 200;

interface CameraAccessPanelProps {
  cameraId: string;
  cameraName?: string;
}

const ACCESS_LEVELS = {
  viewer: { labelKey: 'levels.viewer.label', color: 'bg-info/10 text-info' },
  operator: { labelKey: 'levels.operator.label', color: 'bg-warning/10 text-warning' },
  full: { labelKey: 'levels.full.label', color: 'bg-success/10 text-success' },
} as const;

export function CameraAccessPanel({ cameraId, cameraName }: CameraAccessPanelProps) {
  const { t } = useTranslation('common');
  // The server's own rule for a grant (modules/cameras/api.py): next to the permission a "write" level at the site.
  const mayGrant = useMayWrite('cameras.access');
  const { toast } = useToast();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const [showAddForm, setShowAddForm] = useState(false);

  // Fetch grants for this camera
  const { data: grantsData, isLoading, isError, refetch } = useQuery({
    queryKey: ['camera-access-grants', cameraId],
    queryFn: async () => (await cameraAccessApi.listGrants({ camera_id: cameraId })).data,
  });

  const grants = grantsData?.items ?? [];

  // Delete mutation
  const deleteMut = useMutation({
    mutationFn: (grantId: string) => cameraAccessApi.deleteGrant(grantId),
    onSuccess: () => {
      toast({ title: t('CameraAccessPanel.toasts.revoked') });
      queryClient.invalidateQueries({ queryKey: ['camera-access-grants', cameraId] });
    },
    onError: (err) => toast({ title: t('CameraAccessPanel.toasts.revokeFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any }),
  });

  // Update mutation
  const updateMut = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Parameters<typeof cameraAccessApi.updateGrant>[1] }) =>
      cameraAccessApi.updateGrant(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['camera-access-grants', cameraId] });
    },
    onError: (err) => toast({ title: t('CameraAccessPanel.toasts.updateFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any }),
  });

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-sm font-semibold flex items-center gap-2">
            <Shield className="h-4 w-4" />
            {t('CameraAccessPanel.title')}
          </h2>
          <p className="text-xs text-muted-foreground mt-0.5">
            {t('CameraAccessPanel.description', { camera: cameraName || t('CameraAccessPanel.thisCamera') })}
          </p>
        </div>
        <Button size="sm" className="gap-1.5" disabled={!mayGrant} onClick={() => setShowAddForm(!showAddForm)}>
          {showAddForm ? <X className="h-4 w-4" /> : <UserPlus className="h-4 w-4" />}
          {showAddForm ? t('CameraAccessPanel.actions.cancel') : t('CameraAccessPanel.actions.grantAccess')}
        </Button>
      </div>

      {/* Add Grant Form */}
      {showAddForm && (
        <AddGrantForm
          cameraId={cameraId}
          onSuccess={() => {
            setShowAddForm(false);
            refetch();
          }}
        />
      )}

      {/* Loading / Error */}
      {isLoading && (
        <div className="flex items-center justify-center gap-2 p-6 text-muted-foreground">
          <Loader2 className="h-5 w-5 animate-spin" />
          <span className="text-sm">{t('CameraAccessPanel.loading')}</span>
        </div>
      )}
      {isError && (
        <div role="alert" className="flex items-center gap-2 p-3 text-sm text-destructive bg-destructive/10 rounded-md">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          {t('CameraAccessPanel.loadError')}
          <Button size="sm" variant="outline" className="ml-2 h-7 text-xs" onClick={() => refetch()}>{t('CameraAccessPanel.actions.retry')}</Button>
        </div>
      )}

      {/* Grants List */}
      {!isLoading && !isError && grants.length === 0 && (
        <Card>
          <CardContent noOffset className="p-6 text-center text-muted-foreground">
            <Shield className="h-8 w-8 mx-auto mb-2 opacity-40" />
            <p className="text-sm font-medium">{t('CameraAccessPanel.empty.title')}</p>
            <p className="text-xs mt-1">
              {t('CameraAccessPanel.empty.descBefore')} <Badge variant="secondary" className="text-[10px]">cameras.view</Badge> {t('CameraAccessPanel.empty.descAfter')}
            </p>
          </CardContent>
        </Card>
      )}

      {grants.length > 0 && (
        <Card>
          <div className="divide-y">
            {grants.map((grant) => (
              <GrantRow
                key={grant.id}
                grant={grant}
                onUpdate={(data) => updateMut.mutate({ id: grant.id, data })}
                onDelete={async () => {
                  const user = grant.user_name || grant.user_email || t('CameraAccessPanel.unknownUser');
                  const ok = await confirm({
                    title: t('CameraAccessPanel.confirmRevoke', { user }),
                    description: t('CameraAccessPanel.confirmRevokeBody'),
                    items: [cameraName ? `${user}: ${cameraName}` : user],
                    confirmLabel: t('CameraAccessPanel.actions.revokeAccess'),
                    destructive: true,
                  });
                  if (ok) {
                    deleteMut.mutate(grant.id);
                  }
                }}
                mayGrant={mayGrant}
                isPending={updateMut.isPending || deleteMut.isPending}
              />
            ))}
          </div>
        </Card>
      )}

      {/* Info banner */}
      <div className="text-xs text-muted-foreground bg-muted/30 rounded-lg p-3 space-y-1">
        <p className="font-medium">{t('CameraAccessPanel.info.heading')}</p>
        <ul className="list-disc list-inside space-y-0.5 ml-1">
          <li>{t('CameraAccessPanel.info.orgAdmins')}</li>
          <li>{t('CameraAccessPanel.info.siteAdmins')}</li>
          <li>{t('CameraAccessPanel.info.otherRoles')}</li>
          <li>{t('CameraAccessPanel.info.explicitGrants')}</li>
          <li>{t('CameraAccessPanel.info.notLimited')}</li>
          <li>{t('CameraAccessPanel.info.groupGrants')}</li>
          <li>{t('CameraAccessPanel.info.timeLimited')}</li>
        </ul>
      </div>
    </div>
  );
}

// ── Grant Row Component ──────────────────────────────────────────────────────

function GrantRow({
  grant,
  onUpdate,
  onDelete,
  mayGrant,
  isPending,
}: {
  grant: CameraAccessGrant;
  onUpdate: (data: Parameters<typeof cameraAccessApi.updateGrant>[1]) => void;
  onDelete: () => void;
  mayGrant: boolean;
  isPending: boolean;
}) {
  const { t } = useTranslation(['common', 'cameras']);
  const level = ACCESS_LEVELS[grant.access_level as keyof typeof ACCESS_LEVELS] || ACCESS_LEVELS.viewer;
  const isExpired = grant.expires_at && new Date(grant.expires_at) < new Date();
  const who = grant.user_name || grant.user_email || t('CameraAccessPanel.unknownUser');

  return (
    <div className={cn('flex items-center gap-3 px-4 py-3', isExpired && 'text-muted-foreground')}>
      {/* User info */}
      <div className="flex-1 min-w-0">
        <div className="flex flex-wrap items-center gap-x-2">
          <span title={who} className="text-sm font-medium truncate">{who}</span>
          {grant.user_email && grant.user_name && (
            <span title={grant.user_email} className="text-xs text-muted-foreground truncate">{grant.user_email}</span>
          )}
        </div>
        <div className="flex items-center gap-2 mt-1">
          <Badge variant="secondary" className={cn('text-[10px]', level.color)}>
            {t(`CameraAccessPanel.${level.labelKey}`)}
          </Badge>
          {/* Capability icons */}
          <div className="flex items-center gap-1.5 text-muted-foreground">
            {grant.can_live && <span title={t('CameraAccessPanel.capabilities.live')}><Eye className="h-3 w-3" /></span>}
            {grant.can_playback && <span title={t('CameraAccessPanel.capabilities.playback')}><Video className="h-3 w-3" /></span>}
            {grant.can_ptz && <span title={t('CameraAccessPanel.capabilities.ptz')}><Move className="h-3 w-3" /></span>}
            {grant.can_export && <span title={t('CameraAccessPanel.capabilities.export')}><Download className="h-3 w-3" /></span>}
            {grant.can_configure && <span title={t('CameraAccessPanel.capabilities.configure')}><Settings className="h-3 w-3" /></span>}
          </div>
          {isExpired && (
            <Badge variant="destructive" className="text-[10px]">{t('CameraAccessPanel.expired')}</Badge>
          )}
          {grant.expires_at && !isExpired && (
            <span className="text-[10px] text-muted-foreground flex items-center gap-0.5">
              <Clock className="h-3 w-3" />
              {t('CameraAccessPanel.expiresOn', { date: formatDateTime(new Date(grant.expires_at), 'date') })}
            </span>
          )}
        </div>
      </div>

      {/* Access level selector */}
      <Select
        value={grant.access_level}
        disabled={!mayGrant}
        onValueChange={(v) => {
          const presets = {
            viewer: { can_live: true, can_playback: false, can_ptz: false, can_export: false, can_configure: false },
            operator: { can_live: true, can_playback: true, can_ptz: true, can_export: false, can_configure: false },
            full: { can_live: true, can_playback: true, can_ptz: true, can_export: true, can_configure: true },
          };
          onUpdate({ access_level: v, ...presets[v as keyof typeof presets] });
        }}
      >
        <SelectTrigger aria-label={t('cameras:CameraAccessPanel.accessLevelOf', { name: who })} className="w-[125px] h-8 text-xs">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="viewer">{t('CameraAccessPanel.levels.viewer.label')}</SelectItem>
          <SelectItem value="operator">{t('CameraAccessPanel.levels.operator.label')}</SelectItem>
          <SelectItem value="full">{t('CameraAccessPanel.levels.full.label')}</SelectItem>
        </SelectContent>
      </Select>

      {/* Delete */}
      <Button
        size="icon"
        variant="ghost"
        className="h-8 w-8 text-muted-foreground hover:text-destructive"
        onClick={onDelete}
        disabled={!mayGrant || isPending}
        aria-label={t('cameras:CameraAccessPanel.revokeAccessOf', { name: who })} title={t('CameraAccessPanel.actions.revokeAccess')}
      >
        <Trash2 className="h-4 w-4" />
      </Button>
    </div>
  );
}

// ── Add Grant Form ───────────────────────────────────────────────────────────

function AddGrantForm({
  cameraId,
  onSuccess,
}: {
  cameraId: string;
  onSuccess: () => void;
}) {
  // Only the names of the roles come from "users". Waiting for them took the whole page away and lost the focus.
  const { t } = useTranslation(['common', 'users'], { useSuspense: false });
  const { toast } = useToast();
  const [userId, setUserId] = useState('');
  const [accessLevel, setAccessLevel] = useState('viewer');
  // Days until the grant expires; empty means it does not expire. Until 2026-12-08 a typed 0, -1 or 400 was
  // dropped without a word and the grant was created with no expiry at all.
  const [expiresDays, setExpiresDays] = useState<number | null>(null);
  const queryClient = useQueryClient();

  // Whom a grant can be given to. The list of users is for organization administrators, and a site administrator
  // manages camera grants too: the form had nobody to choose.
  const peopleQuery = useQuery({
    queryKey: ['camera-access-people'],
    queryFn: () => readAllPages(PEOPLE_PAGE, (page) => cameraAccessApi.listPeople({ page, per_page: PEOPLE_PAGE })),
    staleTime: 60_000,
  });
  const people = peopleQuery.data ?? [];
  const personLabel = (person: CameraAccessPerson) => t('CameraAccessPanel.form.person', {
    // An account without a name is told apart by the start of its ID; its sign-in name is not shown here.
    name: person.name?.trim() || t('CameraAccessPanel.form.unnamed', { id: person.id.slice(0, 8) }),
    role: t(`users:UsersPage.roles.${person.role}`, { defaultValue: humanizeValue(person.role) }),
  });

  const createMut = useMutation({
    mutationFn: () => {
      const presets = {
        viewer: { can_live: true, can_playback: false, can_ptz: false, can_export: false, can_configure: false },
        operator: { can_live: true, can_playback: true, can_ptz: true, can_export: false, can_configure: false },
        full: { can_live: true, can_playback: true, can_ptz: true, can_export: true, can_configure: true },
      };
      const data: Parameters<typeof cameraAccessApi.createGrant>[0] = {
        user_id: userId,
        camera_id: cameraId,
        access_level: accessLevel,
        ...presets[accessLevel as keyof typeof presets],
      };
      if (expiresDays != null) {
        const d = new Date();
        d.setDate(d.getDate() + expiresDays);
        data.expires_at = d.toISOString();
      }
      return cameraAccessApi.createGrant(data);
    },
    onSuccess: () => {
      toast({ title: t('CameraAccessPanel.toasts.granted') });
      queryClient.invalidateQueries({ queryKey: ['camera-access-grants', cameraId] });
      onSuccess();
    },
    onError: (err) => toast({ title: t('CameraAccessPanel.toasts.grantFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any }),
  });

  return (
    <Card>
      <CardContent noOffset className="p-4 space-y-3">
        <FailedRead read={peopleQuery} />
        {peopleQuery.isSuccess && people.length === 0 && (
          <p role="status" className="text-sm text-muted-foreground">{t('CameraAccessPanel.form.nobody')}</p>
        )}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          {/* User select */}
          <div>
            <Label className="text-xs">{t('CameraAccessPanel.form.userLabel')}</Label>
            <Select value={userId} onValueChange={setUserId}>
              <SelectTrigger aria-label={t('CameraAccessPanel.form.userLabel')} className="h-9 text-xs mt-1">
                <SelectValue placeholder={t('CameraAccessPanel.form.userPlaceholder')} />
              </SelectTrigger>
              <SelectContent>
                {people.map((person) => (
                  <SelectItem key={person.id} value={person.id}>{personLabel(person)}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          {/* Access level */}
          <div>
            <Label className="text-xs">{t('CameraAccessPanel.form.accessLevelLabel')}</Label>
            <Select value={accessLevel} onValueChange={setAccessLevel}>
              <SelectTrigger aria-label={t('CameraAccessPanel.form.accessLevelLabel')} className="h-9 text-xs mt-1">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="viewer">{t('CameraAccessPanel.form.options.viewer')}</SelectItem>
                <SelectItem value="operator">{t('CameraAccessPanel.form.options.operator')}</SelectItem>
                <SelectItem value="full">{t('CameraAccessPanel.form.options.full')}</SelectItem>
              </SelectContent>
            </Select>
          </div>

          {/* Expiry */}
          <div>
            <Label className="text-xs">{t('CameraAccessPanel.form.expiresLabel')}</Label>
            <IntegerInput aria-label={t('CameraAccessPanel.form.expiresLabel')}
              min={1}
              max={365}
              placeholder={t('CameraAccessPanel.form.expiresPlaceholder')}
              value={expiresDays}
              onValueChange={setExpiresDays}
              onClear={() => setExpiresDays(null)}
              className="h-9 text-xs mt-1"
            />
          </div>
        </div>

        <div className="flex justify-end">
          <Button
            size="sm"
            className="gap-1.5"
            onClick={() => createMut.mutate()}
            disabled={!userId || createMut.isPending}
          >
            {createMut.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Shield className="h-4 w-4" />}
            {t('CameraAccessPanel.actions.grantAccess')}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
