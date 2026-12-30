// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * PBXSettingsTab · connection-settings + danger-zone tab for the PBX detail page.
 *
 * Extracted from PBXDetailPage as part of the monolith breakup. This tab owns
 * its own form state (`settingsForm`, `showPassword`, `settingsInitialized`)
 * since none of it is needed by the parent or sibling tabs. The parent only
 * supplies the source `pbx` data (used to seed the form once) and the three
 * mutations that act on it (save / test connection / delete).
 *
 * Behaviourally identical to the inline implementation: form initialises once
 * from `pbx.settings`, the password reveal toggle is local, and the Delete
 * button asks for confirmation in the shared in-app dialog first.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { UseMutationResult } from '@tanstack/react-query';
import {
  Save, Plug, Loader2, Trash2, Eye, EyeOff,
} from 'lucide-react';
import { useMayWrite, useSiteAllows } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { DisabledReason } from '@/components/ui/disabled-reason';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { Label, RequiredMark } from '@/components/ui/label';
import { CheckedInput } from '@/components/ui/checked-input';
import { netProblem } from '@/lib/netInput';
import { Separator } from '@/components/ui/separator';
import { useConfirm } from '@/hooks';
import type { PBXSystem } from '../types';

export interface PBXSettingsTabProps {
  pbx: PBXSystem | null;
  pbxName: string;
  updatePBXMutation: UseMutationResult<any, unknown, any, unknown>;
  connectMutation: UseMutationResult<any, unknown, void, unknown>;
  deletePBXMutation: UseMutationResult<any, unknown, void, unknown>;
}

/** The form as the saved PBX fills it: the starting values, and what "unsaved changes" is measured against. */
function formFromPbx(pbx: PBXSystem) {
  const s = (pbx.settings || {}) as Record<string, string>;
  return {
    name: pbx.name,
    ip_address: pbx.ip_address || '',
    api_port: pbx.api_port || 443,
    sip_port: pbx.sip_port || 5060,
    description: pbx.description || '',
    api_username: s.api_username || '',
    api_password: s.api_password || '',
    // The reply never holds the API application, so its fields start empty: left empty, the saved one stays.
    api_client_id: '',
    api_client_secret: '',
  };
}

export function PBXSettingsTab({
  pbx,
  pbxName,
  updatePBXMutation,
  connectMutation,
  deletePBXMutation,
}: PBXSettingsTabProps) {
  const { t } = useTranslation('voip');
  // The server's own rule for every change here (modules/voip/api.py).
  const mayWrite = useMayWrite('voip.manage_phones');
  // Deleting removes a record, which takes an "admin" level at the site.
  const mayDelete = useSiteAllows('admin') && mayWrite;
  const confirm = useConfirm();
  const [settingsInitialized, setSettingsInitialized] = useState(false);
  const [settingsForm, setSettingsForm] = useState({
    name: '', ip_address: '', api_port: 443, sip_port: 5060,
    description: '', api_username: '', api_password: '', api_client_id: '', api_client_secret: '',
  });
  const [showPassword, setShowPassword] = useState(false);

  useEffect(() => {
    if (pbx && !settingsInitialized) {
      setSettingsForm(formFromPbx(pbx));
      setSettingsInitialized(true);
    }
  }, [pbx, settingsInitialized]);

  // Test connection checks the SAVED settings (the server's connect call takes no values). With edits on screen a pass
  // would say nothing about them, so the button waits for Save. Name and description do not change the connection.
  const saved = pbx ? formFromPbx(pbx) : null;
  const unsavedConnection = !!saved && settingsInitialized && (
    settingsForm.ip_address.trim() !== saved.ip_address || settingsForm.api_port !== saved.api_port
    || settingsForm.api_username.trim() !== saved.api_username || settingsForm.api_password !== saved.api_password
    || !!settingsForm.api_client_id.trim() || !!settingsForm.api_client_secret
  );

  // A new address or API port forgets every saved credential, the AMI and ARI secrets included (service.update_pbx
  // "retarget"); a save without a new password is refused when any was saved. The reply never says which are saved,
  // so the form says so rather than requiring a password a PBX without credentials does not need.
  const retarget = !!saved && settingsInitialized && (
    settingsForm.ip_address.trim() !== saved.ip_address || settingsForm.api_port !== saved.api_port
  );

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>{t('PBXSettingsTab.connection.title')}</CardTitle>
          <CardDescription>{t('PBXSettingsTab.connection.description')}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-2 gap-4">
            <div className="grid gap-2">
              <Label>{t('PBXSettingsTab.fields.displayName')}<RequiredMark /></Label>
              <Input required aria-label={t('PBXSettingsTab.fields.displayName')} value={settingsForm.name}
                onChange={(e) => setSettingsForm({ ...settingsForm, name: e.target.value })} />
            </div>
            <div className="grid gap-2">
              <Label>{t('PBXSettingsTab.fields.description')}</Label>
              <Input aria-label={t('PBXSettingsTab.fields.description')} value={settingsForm.description}
                onChange={(e) => setSettingsForm({ ...settingsForm, description: e.target.value })} />
            </div>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-4">
            <div className="grid gap-2">
              <Label>{t('PBXSettingsTab.fields.ipAddress')}<RequiredMark /></Label>
              <CheckedInput required check="address" aria-label={t('PBXSettingsTab.fields.ipAddress')} value={settingsForm.ip_address}
                onChange={(e) => setSettingsForm({ ...settingsForm, ip_address: e.target.value })} />
            </div>
            <div className="grid gap-2">
              <Label>{t('PBXSettingsTab.fields.apiPort')}</Label>
              <IntegerInput aria-label={t('PBXSettingsTab.fields.apiPort')} min={1} max={65535} value={settingsForm.api_port}
                onValueChange={(n) => setSettingsForm({ ...settingsForm, api_port: n })} />
            </div>
            <div className="grid gap-2">
              <Label>{t('PBXSettingsTab.fields.sipPort')}</Label>
              <IntegerInput aria-label={t('PBXSettingsTab.fields.sipPort')} min={1} max={65535} value={settingsForm.sip_port}
                onValueChange={(n) => setSettingsForm({ ...settingsForm, sip_port: n })} />
            </div>
          </div>
          <Separator />
          <h3 className="text-sm font-medium">{t('PBXSettingsTab.auth.heading')}</h3>
          <div className="grid grid-cols-2 gap-4">
            <div className="grid gap-2">
              <Label>{t('PBXSettingsTab.fields.username')}</Label>
              <Input aria-label={t('PBXSettingsTab.fields.username')} value={settingsForm.api_username}
                onChange={(e) => setSettingsForm({ ...settingsForm, api_username: e.target.value })} />
            </div>
            <div className="grid gap-2">
              <Label>{t('PBXSettingsTab.fields.password')}</Label>
              <div className="relative">
                <Input className="pr-10" aria-label={t('PBXSettingsTab.fields.password')}
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  value={settingsForm.api_password}
                  onChange={(e) => setSettingsForm({ ...settingsForm, api_password: e.target.value })}
                />
                <button
                  type="button"
                  aria-pressed={showPassword}
                  aria-label={showPassword ? t('common:hidePassword') : t('common:showPassword')}
                  className="absolute right-1 top-1/2 -translate-y-1/2 inline-flex h-7 w-7 items-center justify-center rounded-md text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  onClick={() => setShowPassword(!showPassword)}
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
          </div>
          <p className="text-xs text-muted-foreground">{t('PBXPage.dialog.loginHint')}</p>
          <div className="grid gap-2">
            <p className="text-xs text-muted-foreground">{t('PBXSettingsTab.auth.application')}</p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="grid gap-2">
                <Label>{t('PBXPage.dialog.fields.clientId')}</Label>
                <Input verbatim aria-label={t('PBXPage.dialog.fields.clientId')} autoComplete="off" value={settingsForm.api_client_id}
                  onChange={(e) => setSettingsForm({ ...settingsForm, api_client_id: e.target.value })} />
              </div>
              <div className="grid gap-2">
                <Label>{t('PBXPage.dialog.fields.clientSecret')}</Label>
                <Input aria-label={t('PBXPage.dialog.fields.clientSecret')} type="password" autoComplete="new-password" value={settingsForm.api_client_secret}
                  onChange={(e) => setSettingsForm({ ...settingsForm, api_client_secret: e.target.value })} />
              </div>
            </div>
          </div>
          {retarget && (
            <p role="status" className={settingsForm.api_password || settingsForm.api_client_secret ? 'text-xs text-muted-foreground' : 'text-xs text-warning'}>
              {t('PBXSettingsTab.retargetForgetsCredentials')}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-3 pt-2">
            <Button
              onClick={() => updatePBXMutation.mutate({
                name: settingsForm.name.trim(),
                ip_address: settingsForm.ip_address.trim(),
                api_port: settingsForm.api_port,
                sip_port: settingsForm.sip_port,
                // An emptied description or username is sent empty, which the server stores as cleared (an empty
                // username means the default login). Leaving them out kept the old value while the page said saved.
                // The password is never read back, so an empty box means "keep the current one".
                description: settingsForm.description.trim(),
                api_username: settingsForm.api_username.trim(),
                api_password: settingsForm.api_password || undefined,
                api_client_id: settingsForm.api_client_id.trim() || undefined,
                api_client_secret: settingsForm.api_client_secret || undefined,
              }, {
                // The saved secrets are never read back. Left in the form they counted as unsaved, and the test stayed off.
                onSuccess: (done) => {
                  if (done) setSettingsForm((f) => ({ ...f, api_password: '', api_client_id: '', api_client_secret: '' }));
                },
              })}
              // The add form requires a name and an address; saving them emptied left a PBX FreeSDN could not reach.
              disabled={!mayWrite || updatePBXMutation.isPending || !settingsForm.name.trim() || !settingsForm.ip_address.trim() || netProblem('address', settingsForm.ip_address)}
            >
              {updatePBXMutation.isPending
                ? <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                : <Save className="h-4 w-4 mr-2" />}
              {t('PBXSettingsTab.actions.saveSettings')}
            </Button>
            <DisabledReason reason={unsavedConnection ? t('PBXSettingsTab.actions.testNeedsSave') : undefined}>
              <Button variant="outline"
                onClick={() => connectMutation.mutate()}
                disabled={!mayWrite || connectMutation.isPending || unsavedConnection}
              >
                {connectMutation.isPending
                  ? <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                  : <Plug className="h-4 w-4 mr-2" />}
                {t('PBXSettingsTab.actions.testConnection')}
              </Button>
            </DisabledReason>
          </div>
        </CardContent>
      </Card>

      <Card className="border-destructive/20">
        <CardHeader>
          <CardTitle className="text-destructive">{t('PBXSettingsTab.dangerZone.title')}</CardTitle>
          <CardDescription>{t('PBXSettingsTab.dangerZone.description')}</CardDescription>
        </CardHeader>
        <CardContent>
          <Button disabled={!mayDelete || deletePBXMutation.isPending} variant="destructive" size="sm"
            onClick={async () => {
              const ok = await confirm({
                title: t('VoIPPage.confirm.deletePbxTitle', { name: pbxName }),
                description: t('VoIPPage.confirm.deletePbxBody'),
                items: [pbxName],
                confirmLabel: t('PBXSettingsTab.actions.deletePBX'),
                destructive: true,
              });
              if (ok) {
                deletePBXMutation.mutate();
              }
            }}
          >
            {deletePBXMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Trash2 className="h-4 w-4 mr-2" />} {t('PBXSettingsTab.actions.deletePBX')}
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
