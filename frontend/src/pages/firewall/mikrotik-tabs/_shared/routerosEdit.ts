// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What a MikroTik edit dialog stages. An edit is a RouterOS PATCH: a property the body leaves out stays as it is.
 *
 * Until 2026-12-08 the DHCP, DNS, route and pool edit dialogs sent the whole form minus its empty fields, so an
 * emptied comment, lease time or pool stayed on the router while the page said saved, and resending every field could
 * undo a change made on the router after the dialog opened. Now an edit sends only what the dialog changed. An emptied
 * comment goes as "" (RouterOS clears it), as does a field a dialog lists as clearable. Another emptied field is not
 * staged: on the lab CHR (RouterOS 7.25.2) an empty time or number is refused, an empty reference is read as a name
 * prefix, and unset is no command on these menus. The server refuses the same (`adapter_mikrotik_clears.py`).
 */
import type { TFunction } from 'i18next';

export interface RouterosEdit {
  /** The changed properties, RouterOS names, values as the router takes them. */
  payload: Record<string, string>;
  /** Properties the dialog emptied that an edit cannot clear. */
  kept: string[];
}

/**
 * Properties an edit may clear by sending "": the comment, unless a dialog passes its own set. Mirrors `CLEARABLE` in
 * the backend's `adapter_mikrotik_clears.py` (checked field by field on the lab CHR, RouterOS 7.25.2).
 */
export const COMMENT_ONLY: ReadonlySet<string> = new Set(['comment']);

export function routerosEdit(
  next: Record<string, string>,
  before: Record<string, string>,
  clearable: ReadonlySet<string> = COMMENT_ONLY,
): RouterosEdit {
  const payload: Record<string, string> = {};
  const kept: string[] = [];
  for (const [key, value] of Object.entries(next)) {
    if (value === (before[key] ?? '')) continue;
    if (value === '' && !clearable.has(key)) kept.push(key);
    else payload[key] = value;
  }
  return { payload, kept };
}

/** A create sends only the fields given. */
export function givenFields(next: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(next).filter(([, value]) => value !== ''));
}

interface Toast {
  (props: { title: string; description?: string; variant?: 'default' | 'destructive' }): unknown;
}

/**
 * Whether the edit should be staged. Says why not when a field cannot be cleared, and closes the dialog when nothing
 * changed.
 */
export function editToStage(edit: RouterosEdit, t: TFunction, toast: Toast, close: () => void): boolean {
  if (edit.kept.length > 0) {
    toast({
      title: t('MikroTikEdit.cannotClearTitle'),
      description: t('MikroTikEdit.cannotClear', { fields: edit.kept.join(', ') }),
      variant: 'destructive',
    });
    return false;
  }
  if (Object.keys(edit.payload).length === 0) {
    close();
    toast({ title: t('MikroTikEdit.nothingChanged') });
    return false;
  }
  return true;
}
