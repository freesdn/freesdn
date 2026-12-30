// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { ReactNode } from 'react';
import { useQuery, type UseQueryResult } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';

import { useMayRead } from '@/components/auth/writeAccess';
import { Label } from '@/components/ui/label';
import { Skeleton } from '@/components/ui/skeleton';
import { devicesApi, sitesApi, type AlertInstance } from '@/lib/api';
import { isNotFoundError } from '@/lib/api/errors';

/**
 * Two cells for the grid in the details of an alert: the device and the site it is about, each a link to its page. A
 * rule raises one alert for each device, all with the same title; the message names the device since 27.01.0-beta.9,
 * and one that fired before gives only the reading.
 */
export function AlertSubject({ alert }: { alert: Pick<AlertInstance, 'device_id' | 'site_id'> }) {
  const { t } = useTranslation('alerts');
  const deviceId = useMayRead('device:read') ? alert.device_id : null;
  const siteId = useMayRead('site:read') ? alert.site_id : null;
  // The keys and answers of the two detail pages.
  const device = useQuery<{ name: string }>({
    queryKey: ['device', deviceId],
    queryFn: async () => (await devicesApi.getById(deviceId!)).data,
    enabled: !!deviceId,
  });
  const site = useQuery<{ name: string }>({
    queryKey: ['site', siteId],
    queryFn: async () => (await sitesApi.getById(siteId!)).data,
    enabled: !!siteId,
  });
  return (
    <>
      {deviceId && <Cell label={t('AlertsPage.detail.device')} to={`/devices/${deviceId}`} read={device} />}
      {siteId && <Cell label={t('AlertsPage.detail.site')} to={`/sites/${siteId}`} read={site} />}
    </>
  );
}

function Cell({ label, to, read }: { label: string; to: string; read: UseQueryResult<{ name: string }> }) {
  const { t } = useTranslation('alerts');
  let value: ReactNode;
  if (read.data) value = <Link to={to} className="text-primary hover:underline">{read.data.name}</Link>;
  else if (read.isLoading) value = <Skeleton className="h-4 w-24" />;
  else value = t(isNotFoundError(read.error) ? 'AlertsPage.detail.goneFromFreeSDN' : 'AlertsPage.detail.nameUnread');
  return (
    <div>
      <Label className="text-muted-foreground">{label}</Label>
      <div className="mt-1 break-words">{value}</div>
    </div>
  );
}
