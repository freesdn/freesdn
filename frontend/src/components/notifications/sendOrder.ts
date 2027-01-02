// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What a notification provider does for its channel (project decision 2026-12-22): the first one sends, the other
 * enabled ones are backups and send only when it fails. The server says the place of each in `send_order`; a server
 * that does not send the field has no backups, so nothing is said about them.
 */
import type { NotificationProvider } from '@/lib/api';

export type SendRole = { kind: 'sends' } | { kind: 'backup'; position: number } | { kind: 'off' };

type Ordered = Pick<NotificationProvider, 'send_order'>;

/** Null: the server does not say. */
export function sendRole(provider: Ordered): SendRole | null {
  const order = provider.send_order;
  if (order === undefined) return null;
  if (order === null) return { kind: 'off' };
  return order <= 1 ? { kind: 'sends' } : { kind: 'backup', position: order - 1 };
}

export const knowsSendOrder = (providers: Ordered[]) => providers.some((p) => p.send_order !== undefined);

/** The one that sends first, then its backups, then those that are off. */
export const bySendOrder = (a: Ordered, b: Ordered) =>
  (a.send_order ?? Number.MAX_SAFE_INTEGER) - (b.send_order ?? Number.MAX_SAFE_INTEGER);
