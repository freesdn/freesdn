// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Loader2, Network, Save } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { DisabledReason } from '@/components/ui/disabled-reason';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { Label } from '@/components/ui/label';
import { useToast } from '@/hooks/use-toast';
import { camerasApi, getApiErrorMessage } from '@/lib/api';
import { parseApiError } from '@/lib/api/errors';
import { deviceHostValid } from '@/lib/hostUrl';
import { leadsTo } from './streamAddress';

interface AddressedCamera {
  id: string;
  ip_address: string;
  port?: number | null;
}
interface Change {
  ip_address?: string;
  port?: number;
  username?: string;
  password?: string;
}

const sameHost = (a: string, b: string) => a.trim().replace(/\.$/, '').toLowerCase() === b.trim().replace(/\.$/, '').toLowerCase();

/**
 * Where a standalone camera is reached, and its login. The stored login goes only to the address it was given for: the
 * server refuses a new address or port without the password (409, CameraLoginWouldMove), unless none is stored, which
 * its answer does not say. So the field asks for it, and an empty one is left to the server to judge.
 */
export function CameraAddressCard({ camera }: { camera: AddressedCamera }) {
  const { t } = useTranslation('cameras');
  // The server's own rule for a change here (modules/cameras/api.py).
  const mayManage = useMayWrite('cameras.manage');
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [host, setHost] = useState(camera.ip_address);
  const [port, setPort] = useState<number | null>(camera.port ?? null);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  useEffect(() => setHost(camera.ip_address), [camera.ip_address]);
  useEffect(() => setPort(camera.port ?? null), [camera.port]);

  const change: Change = {};
  if (!sameHost(host, camera.ip_address)) change.ip_address = host.trim();
  if (port !== null && port !== camera.port) change.port = port;
  const moves = change.ip_address !== undefined || change.port !== undefined;
  if (username.trim()) change.username = username.trim();
  if (password) change.password = password;
  const hostInvalid = !deviceHostValid(host);
  const canSave = mayManage && Object.keys(change).length > 0 && !hostInvalid;

  const save = useMutation({
    mutationFn: async (data: Change) => (await camerasApi.update(camera.id, data)).data,
    onSuccess: (saved, data) => {
      setUsername('');
      setPassword('');
      // The card compares with the camera as last read: without this it asked for the password again until the next read.
      queryClient.setQueryData<{ data: AddressedCamera }>(['camera', camera.id], (old) => old && { ...old, data: { ...old.data, ...saved } });
      // Whatever was read of this camera (image, presets, health, recordings) came from the old address or login.
      void queryClient.invalidateQueries({ predicate: ({ queryKey }) => queryKey[0] === 'cameras' || queryKey.includes(camera.id) });
      // The server moves the stored stream addresses along, but not one with a login in it: that was given for the old
      // address (E1510).
      const oldPort = data.ip_address === undefined ? camera.port : undefined;
      const left = (data.ip_address !== undefined || data.port !== undefined)
        && [saved?.rtsp_main_stream, saved?.rtsp_sub_stream].some((a) => leadsTo(a, camera.ip_address, oldPort));
      toast({
        title: t('CameraDetailPage.overview.address.savedToast'),
        description: left ? t('CameraDetailPage.overview.address.streamsStay') : undefined,
      });
    },
    // The card says a refusal under the password; without this the app shows the server's sentence a second time.
    onError: () => {},
  });
  const asksPassword = save.isError && parseApiError(save.error).status === 409;
  const typed = () => { if (save.isError) save.reset(); };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base flex items-center gap-2">
          <Network className="h-4 w-4" />
          {t('CameraDetailPage.overview.address.title')}
        </CardTitle>
      </CardHeader>
      <CardContent>
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (canSave && !save.isPending) save.mutate(change);
          }}
        >
          <div className="space-y-1">
            <Label htmlFor="camera-address" className="text-xs">{t('common:AddDeviceDialog.manual.ipAddress')}</Label>
            <Input
              verbatim
              id="camera-address"
              value={host}
              readOnly={!mayManage}
              aria-invalid={hostInvalid}
              aria-describedby={hostInvalid ? 'camera-address-error' : undefined}
              onChange={(e) => { setHost(e.target.value); typed(); }}
              className="font-mono text-xs"
            />
            {hostInvalid && <p id="camera-address-error" className="text-xs text-destructive">{t('common:netInput.deviceHost')}</p>}
          </div>
          <div className="space-y-1">
            <Label htmlFor="camera-rtsp-port" className="text-xs">{t('common:AddDeviceDialog.manual.rtspPort')}</Label>
            <IntegerInput
              id="camera-rtsp-port"
              min={1}
              max={65535}
              value={port}
              readOnly={!mayManage}
              onValueChange={(value) => { setPort(value); typed(); }}
              className="font-mono text-xs"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="camera-username" className="text-xs">{t('common:AddDeviceDialog.common.username')}</Label>
            <Input
              verbatim
              id="camera-username"
              value={username}
              maxLength={100}
              readOnly={!mayManage}
              autoComplete="off"
              onChange={(e) => { setUsername(e.target.value); typed(); }}
              placeholder={t('CameraDetailPage.overview.address.keepsStored')}
              className="text-xs"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="camera-password" className="text-xs">{t('common:AddDeviceDialog.common.password')}</Label>
            <Input
              id="camera-password"
              type="password"
              value={password}
              maxLength={200}
              readOnly={!mayManage}
              autoComplete="new-password"
              aria-invalid={asksPassword}
              aria-describedby={mayManage ? 'camera-password-hint' : undefined}
              onChange={(e) => { setPassword(e.target.value); typed(); }}
              placeholder={moves ? undefined : t('CameraDetailPage.overview.address.keepsStored')}
              className="text-xs"
            />
            {mayManage && (
              <p
                id="camera-password-hint"
                role={save.isError ? 'alert' : undefined}
                className={save.isError ? 'text-xs text-destructive' : 'text-xs text-muted-foreground'}
              >
                {save.isError && !asksPassword
                  ? getApiErrorMessage(save.error)
                  : t(`CameraDetailPage.overview.address.${asksPassword ? 'passwordMissing' : moves ? 'passwordAgain' : 'loginHint'}`)}
              </p>
            )}
          </div>
          <DisabledReason reason={mayManage ? undefined : t('common:CameraClockCard.needsManage')}>
            <Button type="submit" size="sm" disabled={!canSave || save.isPending}>
              {save.isPending ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" /> : <Save className="mr-1.5 h-3.5 w-3.5" />}
              {t('CameraDetailPage.overview.address.save')}
            </Button>
          </DisabledReason>
        </form>
      </CardContent>
    </Card>
  );
}
