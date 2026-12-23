// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { Archive, HardDrive } from 'lucide-react';
import { SelectItem } from '@/components/ui/select';

export interface StorageChoice {
  id: string;
  name: string;
  storage_type: string;
  is_active: boolean;
  is_default: boolean;
}

/** What a new backup or schedule starts on: the active default location, else this server's own disk. */
export function defaultStorageChoice(locations: StorageChoice[] | undefined): string {
  const preferred = locations?.find((loc) => loc.is_default && loc.is_active);
  return preferred ? `location:${preferred.id}` : 'local';
}

/** "local" or "location:<id>", as the server wants it. A location that is not listed keeps the type it was saved with. */
export function resolveStorageChoice(value: string, locations: StorageChoice[] | undefined, savedType = 'local') {
  if (!value.startsWith('location:')) return { storage_type: value, storage_location_id: null };
  const id = value.slice('location:'.length);
  return { storage_type: locations?.find((loc) => loc.id === id)?.storage_type ?? savedType, storage_location_id: id };
}

/**
 * The items of a storage select: local storage and the configured locations. S3, SFTP and the like work only through
 * a location (without one the server has no address or sign-in for them), so they are not offered by themselves.
 * `current` keeps a stored choice visible that is no longer offered.
 */
export function StorageChoiceItems({ locations, current, icons, typeLabel }: {
  locations: StorageChoice[] | undefined;
  current: string;
  icons: Record<string, React.ReactNode>;
  typeLabel: (type: string) => string;
}) {
  const { t } = useTranslation('backup');
  const active = (locations ?? []).filter((loc) => loc.is_active);
  const known = current === 'local' || active.some((loc) => current === `location:${loc.id}`);
  const inactive = (locations ?? []).find((loc) => current === `location:${loc.id}`);
  return (
    <>
      <SelectItem value="local">
        <div className="flex items-center gap-2">
          <HardDrive className="h-4 w-4" />
          {t('BackupsPage.storageOptions.local')}
        </div>
      </SelectItem>
      {active.map((loc) => (
        <SelectItem key={loc.id} value={`location:${loc.id}`}>
          <div className="flex min-w-0 items-center gap-2 text-left">
            {icons[loc.storage_type] || <Archive className="h-4 w-4 shrink-0" />}
            <span className="truncate">{loc.name}</span>
            {loc.is_default && (
              <span className="shrink-0 text-xs bg-primary/10 text-primary px-1.5 py-0.5 rounded">
                {t('BackupsPage.storageOptions.default')}
              </span>
            )}
          </div>
        </SelectItem>
      ))}
      {!known && (
        <SelectItem value={current}>
          {inactive
            ? t('BackupsPage.storageOptions.inactive', { name: inactive.name })
            : current.startsWith('location:')
              ? t('BackupsPage.storageOptions.unknownLocation')
              : t('BackupsPage.storageOptions.noLocation', { type: typeLabel(current) })}
        </SelectItem>
      )}
    </>
  );
}
