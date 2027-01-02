// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { useToast } from '@/hooks/use-toast';
import { camerasApi, getApiErrorMessage } from '@/lib/api';

/**
 * Says whether a camera can be moved. FreeSDN finds that out by itself for some cameras only, and never for a channel of
 * a recorder; without it the camera has no PTZ controls. It changes FreeSDN's own entry and sends the camera nothing.
 */
export function PtzSwitch({ cameraId, on }: { cameraId: string; on: boolean }) {
  const { t } = useTranslation('cameras');
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const save = useMutation({
    mutationFn: (value: boolean) => camerasApi.update(cameraId, { has_ptz: value }),
    // Working until the camera is read again, or the switch would jump back for that moment.
    onSuccess: async (_reply, value) => {
      void queryClient.invalidateQueries({ queryKey: ['cameras'] });
      await queryClient.invalidateQueries({ queryKey: ['camera', cameraId] });
      toast({ title: t(`CameraDetailPage.overview.capabilities.${value ? 'movableOn' : 'movableOff'}`) });
    },
    onError: (error) => toast({
      title: t('CameraDetailPage.overview.capabilities.movableFailed'),
      description: getApiErrorMessage(error),
      variant: 'destructive',
    }),
  });

  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between gap-3">
        <Label htmlFor="camera-movable" className="text-sm font-normal">
          {t('CameraDetailPage.overview.capabilities.movable')}
        </Label>
        {/* Not switched off while it works: that would take the keyboard focus from it. */}
        <Switch
          id="camera-movable"
          aria-describedby="camera-movable-hint"
          aria-busy={save.isPending}
          checked={save.isPending ? save.variables : on}
          onCheckedChange={(value) => { if (!save.isPending) save.mutate(value); }}
        />
      </div>
      <p id="camera-movable-hint" className="text-xs text-muted-foreground">
        {t('CameraDetailPage.overview.capabilities.movableHint')}
      </p>
    </div>
  );
}
