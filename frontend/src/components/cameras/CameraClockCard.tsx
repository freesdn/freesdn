// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A Hikvision camera's clock: how it keeps time, its time zone and clock as the camera reports them, and the NTP
 * server it synchronizes with. Someone with `cameras.manage` can point it at an NTP server; that is a staged write
 * which switches the camera to NTP, and the answer shown afterwards is the camera's own read-back. The camera's
 * clock is shown as the camera gave it, not converted to the browser's zone: its own time is the point.
 */
import { useEffect, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Clock } from 'lucide-react';
import { useSiteAllows } from '@/components/auth/writeAccess';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Skeleton } from '@/components/ui/skeleton';
import { DisabledReason } from '@/components/ui/disabled-reason';
import { camerasApi } from '@/lib/api';
import { getApiErrorMessage } from '@/lib/api/errors';
import { isNotSupportedError, liveReadQueryOptions } from '@/lib/api/liveRead';
import { ownClock } from '@/lib/zonedTime';
import { useAuthStore } from '@/stores/authStore';

/** An IP address or host name, as far as the browser can tell: no spaces, only the characters either may hold. */
export function ntpServerProblem(value: string): boolean {
  const v = value.trim();
  return v === '' || v.length > 253 || !/^[A-Za-z0-9.:\-[\]]+$/.test(v);
}

function wholeIn(value: string, min: number, max: number): number | null {
  if (!/^\d+$/.test(value.trim())) return null;
  const n = Number(value.trim());
  return n >= min && n <= max ? n : null;
}

export function CameraClockCard({ cameraId }: { cameraId: string }) {
  const { t } = useTranslation('common');
  const qc = useQueryClient();
  const canManageRole = useAuthStore((s) => s.hasPermission('cameras.manage'));
  const canManage = useSiteAllows('write') && canManageRole;
  const key = ['camera', cameraId, 'time', 'ntp'];
  const clock = useQuery({
    queryKey: key,
    queryFn: () => camerasApi.getNtp(cameraId).then((r) => r.data),
    ...liveReadQueryOptions(1),
  });

  const [server, setServer] = useState('');
  const [port, setPort] = useState('123');
  const [interval, setIntervalText] = useState('60');
  const [touched, setTouched] = useState(false);
  const [saved, setSaved] = useState(false);

  // The form starts from what the camera reports, once.
  const loaded = clock.data;
  useEffect(() => {
    if (!loaded) return;
    setServer((s) => s || loaded.server);
    setPort((p) => (p === '123' && loaded.port ? String(loaded.port) : p));
    setIntervalText((i) => (i === '60' && loaded.interval_minutes ? String(loaded.interval_minutes) : i));
  }, [loaded]);

  const portValue = wholeIn(port, 1, 65535);
  const intervalValue = wholeIn(interval, 1, 10080);
  const serverBad = ntpServerProblem(server);
  const invalid = serverBad || portValue === null || intervalValue === null;

  const save = useMutation({
    mutationFn: () =>
      camerasApi.setNtp(cameraId, { server: server.trim(), port: portValue ?? 123, interval_minutes: intervalValue ?? 60 }),
    onMutate: () => setSaved(false),
    onSuccess: () => {
      setSaved(true);
      qc.invalidateQueries({ queryKey: key });
    },
  });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (invalid || save.isPending) return;
    save.mutate();
  };

  if (clock.isError && isNotSupportedError(clock.error)) return null;

  const row = (label: string, value: string) => (
    <div className="flex justify-between gap-4 text-sm">
      <span className="text-muted-foreground">{label}</span>
      <span className="font-mono text-right wrap-anywhere">{value || '-'}</span>
    </div>
  );

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base flex items-center gap-2">
          <Clock className="h-4 w-4" aria-hidden="true" />
          {t('CameraClockCard.title')}
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {clock.isLoading ? (
          <Skeleton className="h-16 w-full" />
        ) : clock.isError ? (
          <p role="alert" className="text-sm text-destructive">
            {getApiErrorMessage(clock.error, t('CameraClockCard.readFailed'))}
          </p>
        ) : (
          <div className="space-y-1.5">
            {row(t('CameraClockCard.mode'), clock.data?.time_mode ?? '')}
            {row(t('CameraClockCard.timeZone'), clock.data?.time_zone ?? '')}
            {row(t('CameraClockCard.deviceTime'), ownClock(clock.data?.device_time))}
          </div>
        )}

        <form onSubmit={submit} noValidate className="space-y-3">
          <div className="space-y-1.5">
            <Label htmlFor={`ntp-server-${cameraId}`}>{t('CameraClockCard.server')}</Label>
            <Input
              id={`ntp-server-${cameraId}`}
              value={server}
              maxLength={253}
              placeholder="ntp.example.com"
              disabled={!canManage}
              aria-invalid={touched && serverBad}
              aria-describedby={touched && serverBad ? `ntp-server-${cameraId}-err` : undefined}
              onChange={(e) => setServer(e.target.value)}
            />
            {touched && serverBad && (
              <p id={`ntp-server-${cameraId}-err`} className="text-xs text-destructive">
                {t('CameraClockCard.serverInvalid')}
              </p>
            )}
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor={`ntp-port-${cameraId}`}>{t('CameraClockCard.port')}</Label>
              <Input
                id={`ntp-port-${cameraId}`}
                inputMode="numeric"
                value={port}
                disabled={!canManage}
                aria-invalid={touched && portValue === null}
                onChange={(e) => setPort(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor={`ntp-interval-${cameraId}`}>{t('CameraClockCard.interval')}</Label>
              <Input
                id={`ntp-interval-${cameraId}`}
                inputMode="numeric"
                value={interval}
                disabled={!canManage}
                aria-invalid={touched && intervalValue === null}
                onChange={(e) => setIntervalText(e.target.value)}
              />
            </div>
          </div>
          {touched && (portValue === null || intervalValue === null) && (
            <p className="text-xs text-destructive">{t('CameraClockCard.numbersInvalid')}</p>
          )}
          <p className="text-xs text-muted-foreground">{t('CameraClockCard.help')}</p>
          <div className="flex items-center gap-3">
            <DisabledReason reason={canManage ? undefined : t('CameraClockCard.needsManage')}>
              <Button type="submit" size="sm" disabled={!canManage || save.isPending}>
                {save.isPending ? t('CameraClockCard.saving') : t('CameraClockCard.save')}
              </Button>
            </DisabledReason>
            <span role="status" className="text-xs">
              {save.isError ? (
                <span className="text-destructive">
                  {getApiErrorMessage(save.error, t('CameraClockCard.saveFailed'))}
                </span>
              ) : saved ? (
                <span className="text-success">{t('CameraClockCard.saved')}</span>
              ) : null}
            </span>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
