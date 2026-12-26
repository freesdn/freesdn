// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Loader2, Save } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { DisabledReason } from '@/components/ui/disabled-reason';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useToast } from '@/hooks/use-toast';
import { camerasApi, getApiErrorMessage } from '@/lib/api';
import { hasHiddenPart, shownAddress } from './streamAddress';

const FIELDS = ['rtsp_main_stream', 'rtsp_sub_stream'] as const;
type Field = (typeof FIELDS)[number];
type Addresses = Partial<Record<Field, string | null>>;

/**
 * The addresses the live picture of a standalone camera is read from. The server answers without the login an address
 * holds, so only an address that was changed here is sent: the masked one, sent back, would replace the real one.
 */
export function StreamAddressCard({ camera }: { camera: Addresses & { id: string } }) {
  const { t } = useTranslation('cameras');
  // The server's own rule for a change here (modules/cameras/api.py).
  const mayManage = useMayWrite('cameras.manage');
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const main = shownAddress(camera.rtsp_main_stream);
  const sub = shownAddress(camera.rtsp_sub_stream);
  const [typed, setTyped] = useState({ rtsp_main_stream: main, rtsp_sub_stream: sub });
  useEffect(() => setTyped({ rtsp_main_stream: main, rtsp_sub_stream: sub }), [main, sub]);

  const changes: Addresses = {};
  for (const field of FIELDS) {
    const value = typed[field].trim();
    if (value !== shownAddress(camera[field])) changes[field] = value || null;
  }
  const changed = Object.keys(changes).length > 0;

  const save = useMutation({
    mutationFn: (data: Addresses) => camerasApi.update(camera.id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['camera', camera.id] });
      toast({ title: t('CameraDetailPage.overview.streamUrls.savedToast') });
    },
    onError: (err) =>
      toast({ title: t('CameraDetailPage.overview.streamUrls.saveFailedToast'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t('CameraDetailPage.overview.streamUrls.title')}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-xs text-muted-foreground">{t('CameraDetailPage.overview.streamUrls.description')}</p>
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (mayManage && changed && !save.isPending) save.mutate(changes);
          }}
        >
          {FIELDS.map((field) => (
            <div key={field} className="space-y-1">
              <Label htmlFor={`camera-${field}`} className="text-xs">
                {t(`CameraDetailPage.overview.streamUrls.${field === 'rtsp_main_stream' ? 'mainStream' : 'subStream'}`)}
              </Label>
              <Input
                verbatim
                id={`camera-${field}`}
                value={typed[field]}
                maxLength={500}
                readOnly={!mayManage}
                onChange={(e) => setTyped((now) => ({ ...now, [field]: e.target.value }))}
                placeholder="rtsp://192.0.2.20:554/stream1"
                className="font-mono text-xs"
              />
              {hasHiddenPart(camera[field]) && (
                <p className="text-xs text-muted-foreground">{t('CameraDetailPage.overview.streamUrls.hiddenPart')}</p>
              )}
            </div>
          ))}
          <DisabledReason reason={mayManage ? undefined : t('common:CameraClockCard.needsManage')}>
            <Button type="submit" size="sm" disabled={!mayManage || !changed || save.isPending}>
              {save.isPending ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" /> : <Save className="mr-1.5 h-3.5 w-3.5" />}
              {t('CameraDetailPage.overview.streamUrls.save')}
            </Button>
          </DisabledReason>
        </form>
      </CardContent>
    </Card>
  );
}
