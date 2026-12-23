// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { TFunction } from 'i18next';
import type { ProviderType } from '@/lib/api';

/**
 * A provider type ("generic_webhook") as its name. The generic ones translate through
 * NotificationProvidersPage.typeNames (the server names them in English), brand names stay as the server sends them.
 */
export function providerTypeLabel(type: string, types: ProviderType[], t: TFunction): string {
  const name = types.find((pt) => pt.type === type)?.name || type;
  return t(`NotificationProvidersPage.typeNames.${type}`, { defaultValue: name });
}
