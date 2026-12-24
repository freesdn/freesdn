// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { ComponentProps } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';

import { camerasApi, enterpriseApi, nvrApi, sitesApi } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { readAllPages } from '@/lib/api/readAllPages';
import { siteAllows } from '@/lib/siteAccess';
import { useAuthStore } from '@/stores/authStore';

export type ScopeTargetKind = 'site' | 'site_group' | 'device_group' | 'camera' | 'nvr';

interface Target {
  id: string;
  name: string;
  /** Of a camera, a recorder or a device group. */
  site_id?: string | null;
}

/** The page sizes the lists take. */
const PAGE = 100;

const READ: Record<ScopeTargetKind, () => Promise<Target[]>> = {
  site: () => readAllPages<Target>(PAGE, (page) => sitesApi.getAll({ page, per_page: PAGE })),
  site_group: async () => (await enterpriseApi.listSiteGroups()).data,
  device_group: async () => (await enterpriseApi.listDeviceGroups()).data,
  camera: () => readAllPages<Target>(PAGE, (page) => camerasApi.getAll({ limit: PAGE, offset: (page - 1) * PAGE })),
  nvr: () => readAllPages<Target>(PAGE, (page) => nvrApi.getAll({ limit: PAGE, offset: (page - 1) * PAGE })),
};

/**
 * Picks the site, group, camera or recorder a policy, template or job is for, by name: the forms asked for its UUID,
 * which no page shows. A stored target that is not in the list keeps its place, so an edit does not drop it. For an
 * account limited to sites: only what is at a site it may change, since the server refuses the rest.
 */
export function ScopeTargetSelect({
  kind,
  value,
  onChange,
  label,
  exclude,
  ...field
}: {
  kind: ScopeTargetKind;
  value: string;
  /** The id, and the name it had in the list. */
  onChange: (id: string, name: string) => void;
  label: string;
  /** Ids not to offer (they are chosen already). */
  exclude?: string[];
  // What a FormControl around it hands down, so the form's label and error message belong to the field.
} & Pick<ComponentProps<typeof SelectTrigger>, 'id' | 'aria-describedby' | 'aria-invalid'>) {
  const { t } = useTranslation('enterprise');
  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ['enterprise', 'scope-targets', kind],
    queryFn: READ[kind],
    staleTime: 0,
  });
  const access = useAuthStore((s) => s.user?.site_access);
  const writable = (target: Target) => {
    const siteId = kind === 'site' ? target.id : target.site_id;
    return !siteId || siteAllows(access, 'write', siteId);
  };
  const targets = (data ?? [])
    .filter((target) => !exclude?.includes(target.id) && writable(target))
    .sort((a, b) => a.name.localeCompare(b.name));
  const missing = value !== '' && !!data && !targets.some((target) => target.id === value);

  if (isError && !data) {
    return (
      <div role="alert" className="flex min-h-9 flex-wrap items-center gap-2 text-sm text-destructive">
        {t('ScopeTargetSelect.failed')}
        <Button type="button" variant="outline" size="sm" onClick={() => void refetch()}>{t('common:tryAgain')}</Button>
      </div>
    );
  }
  return (
    <Select
      value={value}
      onValueChange={(id) => onChange(id, targets.find((target) => target.id === id)?.name ?? '')}
      disabled={isLoading || (targets.length === 0 && !missing)}
    >
      <SelectTrigger aria-label={label} {...field}>
        <SelectValue
          placeholder={
            isLoading
              ? t('common:loading')
              : targets.length === 0
                ? t(`ScopeTargetSelect.none.${kind}`)
                : t(`ScopeTargetSelect.choose.${kind}`)
          }
        />
      </SelectTrigger>
      <SelectContent>
        {missing && (
          <SelectItem value={value}>
            {data?.find((target) => target.id === value)?.name ?? t('ScopeTargetSelect.unknown', { id: value.slice(0, 8) })}
          </SelectItem>
        )}
        {targets.map((target) => (
          <SelectItem key={target.id} value={target.id}>{target.name}</SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
