// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { TFunction } from 'i18next';
import { typeLabel } from '@/components/ui/type-badge';
import { humanizeValue } from '@/lib/statusText';

/** A device type a driver supports ("iot_device"), in the reader's language (common:DeviceTypeIcon.types). */
export function deviceTypeText(t: TFunction, type: string): string {
  const key = type.toLowerCase().replace(/_device$/, '');
  return t(`common:DeviceTypeIcon.types.${key}`, { defaultValue: typeLabel(type) });
}

/** What a driver can do ("firewall_rules"), in the reader's language. */
export function capabilityText(t: TFunction, capability: string): string {
  return t(`drivers:DriversPage.capabilityNames.${capability}`, { defaultValue: humanizeValue(capability) });
}
