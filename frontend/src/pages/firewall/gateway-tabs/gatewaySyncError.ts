// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { TFunction } from 'i18next';
import { vpnTypeLabel } from '@/lib/vpnType';

const sectionName = (t: TFunction, section: string) => t(`GatewayDetailPage.syncSections.${section}`, { defaultValue: section });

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
    sections: sections.map((k) => sectionName(t, k)).join(', '),
  });
}

/** What the database refuses with (SQLAlchemy); no read of a device ends in one of these. */
const DATABASE_ERROR = /^(?:Data|Integrity|Statement|Programming|Internal|Operational|Interface|NotSupported|Database|DBAPI|InvalidRequest|PendingRollback|Flush)Error$/;

/**
 * The parts a periodic sync did not take over, from its log's `details.errors`. The server puts a failed read and a
 * failed write there alike, and only the reason tells which one it was: "not read: wireguard" (VPN is read type by
 * type), the device's own sentence, or an exception's name. A bare name of no database error says neither. From
 * 27.01.0-beta.9 on `details.not_stored` names the parts that were read and could not be stored; older rows lack it.
 */
export function syncSectionErrorsText(t: TFunction, errors: Record<string, unknown>, notStored: unknown = []): string {
  const unstored = Array.isArray(notStored) ? notStored : [];
  const found: Record<'notRead' | 'notStored' | 'notUpdated', string[]> = { notRead: [], notStored: [], notUpdated: [] };
  for (const [section, value] of Object.entries(errors)) {
    const why = String(value ?? '').trim();
    const types = /^not read: (.+)$/s.exec(why)?.[1];
    if (types) found.notRead.push(`${sectionName(t, section)} (${types.split(/,\s*/).map(vpnTypeLabel).join(', ')})`);
    else if (unstored.includes(section) || why.startsWith('read, but not stored') || DATABASE_ERROR.test(why)) found.notStored.push(sectionName(t, section));
    else (/^(?:[A-Z]\w*)?$/.test(why) ? found.notUpdated : found.notRead).push(sectionName(t, section));
  }
  return (['notRead', 'notStored', 'notUpdated'] as const)
    .filter((kind) => found[kind].length > 0)
    .map((kind) => t(`GatewayDetailPage.syncLogColumns.${kind}`, { sections: found[kind].join(', ') }))
    .join(' · ');
}
