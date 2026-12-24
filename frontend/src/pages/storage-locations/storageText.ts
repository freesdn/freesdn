// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
//
// Words for the kinds of storage and their settings. The server describes them in English only
// (services/backup.py, STORAGE_TYPES), so the whole form was English in every language. A kind or a setting this
// page does not know keeps the server's own text.
import type { TFunction } from 'i18next';
import type { StorageTypeField, StorageTypeInfo } from '@/lib/api/types';

/** `type` is what the server says about the kind, when it is known; `id` is the kind of the location. */
export function storageTypeName(t: TFunction, id: string, type?: Pick<StorageTypeInfo, 'name'>): string {
  return t(`StorageLocationsPage.types.${id}.name`, { defaultValue: type?.name || id });
}

export function storageTypeDescription(t: TFunction, type: Pick<StorageTypeInfo, 'id' | 'description'>): string {
  return t(`StorageLocationsPage.types.${type.id}.description`, { defaultValue: type.description });
}

/** A setting has one word for every kind ("host"), or one of its own for a kind ("local-path"). */
export function storageFieldLabel(t: TFunction, typeId: string, field: Pick<StorageTypeField, 'name' | 'label'>): string {
  return t([`StorageLocationsPage.fieldLabels.${typeId}-${field.name}`, `StorageLocationsPage.fieldLabels.${field.name}`], {
    defaultValue: field.label,
  });
}

/** Most placeholders are examples (a path, an address) and stay as the server has them; a sentence has our words. */
export function storageFieldPlaceholder(t: TFunction, field: Pick<StorageTypeField, 'name' | 'placeholder'>): string {
  return t(`StorageLocationsPage.fieldPlaceholders.${field.name}`, { defaultValue: field.placeholder ?? '' });
}
