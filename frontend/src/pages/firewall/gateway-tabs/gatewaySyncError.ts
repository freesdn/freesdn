// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { TFunction } from 'i18next';

/**
 * What a failed sync leaves in `last_sync_error`. When the gateway was read and not all of it could be stored, the
 * server lists the sections by their internal names ("read, but not stored: dhcp_leases (DataError), ..."): those are
 * named as in the Sync log. Any other reason is the server's own sentence.
 */
export function gatewaySyncErrorText(t: TFunction, error: string): string {
  const list = /^read, but not stored: (.+)$/s.exec(error.trim())?.[1];
  const sections = [...(list ?? '').matchAll(/(\w+) \(/g)].map((m) => m[1]);
  if (sections.length === 0) return error;
  return t('GatewayDetailPage.syncLogColumns.notStored', {
    sections: sections.map((k) => t(`GatewayDetailPage.syncSections.${k}`, { defaultValue: k })).join(', '),
  });
}
