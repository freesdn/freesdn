// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useId, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';

import { devicesApi } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { readAllPages } from '@/lib/api/readAllPages';

interface PickableDevice {
  id: string;
  name: string | null;
  ip_address?: string | null;
  lifecycle_state?: string;
  status?: string;
  is_active?: boolean;
  is_managed?: boolean;
}

/** The largest page GET /devices/ takes. */
const PAGE = 500;

const NOT_NOW = new Set(['adopting', 'provisioning', 'adoption_failed', 'maintenance']);

/**
 * The server's rule (services/managed_devices.py), as far as the list tells: a device a controller reports or that was
 * adopted here stays "discovered" and is managed all the same (E1250). A job names the ones it leaves out, and why.
 */
const isManaged = (d: PickableDevice) =>
  (d.lifecycle_state === 'managed' || d.lifecycle_state === 'discovered') &&
  d.is_active !== false && d.is_managed !== false && !NOT_NOW.has(d.status ?? '');

const nameOf = (device: PickableDevice) => device.name || device.ip_address || device.id;

/** Picks the devices of a bulk job by name. A job runs on managed devices only, so only those are offered. */
export function DevicePicker({
  value,
  onChange,
  label,
  max,
}: {
  value: string[];
  onChange: (ids: string[]) => void;
  label: string;
  /** The most devices one job takes. */
  max: number;
}) {
  const { t } = useTranslation('enterprise');
  const baseId = useId();
  const [search, setSearch] = useState('');
  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ['enterprise', 'device-picker'],
    queryFn: () => readAllPages<PickableDevice>(PAGE, (page) => devicesApi.getAll({ page, per_page: PAGE })),
    staleTime: 0,
  });
  const shown = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (data ?? [])
      .filter(isManaged)
      .filter((d) => !q || nameOf(d).toLowerCase().includes(q) || (d.ip_address ?? '').includes(q))
      .sort((a, b) => nameOf(a).localeCompare(nameOf(b)));
  }, [data, search]);

  if (isError && !data) {
    return (
      <div role="alert" className="flex flex-wrap items-center gap-2 text-sm text-destructive">
        {t('DevicePicker.failed')}
        <Button type="button" variant="outline" size="sm" onClick={() => void refetch()}>{t('common:tryAgain')}</Button>
      </div>
    );
  }
  return (
    <div className="space-y-2">
      <Input
        value={search}
        onChange={(event) => setSearch(event.target.value)}
        placeholder={t('DevicePicker.search')}
        aria-label={t('DevicePicker.search')}
      />
      <div role="group" aria-label={label} className="max-h-48 overflow-y-auto rounded-md border border-border p-2">
        {isLoading ? (
          <p className="p-1 text-sm text-muted-foreground">{t('common:loading')}</p>
        ) : shown.length === 0 ? (
          <p className="p-1 text-sm text-muted-foreground">
            {search.trim() ? t('DevicePicker.noMatch') : t('DevicePicker.none')}
          </p>
        ) : (
          shown.map((device) => {
            const checked = value.includes(device.id);
            return (
              <div key={device.id} className="flex items-center gap-2 rounded px-1 py-1 text-sm">
                <Checkbox
                  id={`${baseId}-${device.id}`}
                  checked={checked}
                  disabled={!checked && value.length >= max}
                  onCheckedChange={(on) =>
                    onChange(on === true ? [...value, device.id] : value.filter((id) => id !== device.id))
                  }
                />
                <label htmlFor={`${baseId}-${device.id}`} className="min-w-0 flex-1 cursor-pointer truncate">
                  {nameOf(device)}
                  {device.name && device.ip_address && <span className="text-muted-foreground"> {device.ip_address}</span>}
                </label>
              </div>
            );
          })
        )}
      </div>
      <p className="text-xs text-muted-foreground">{t('DevicePicker.selected', { count: value.length, max })}</p>
    </div>
  );
}
