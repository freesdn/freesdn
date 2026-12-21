// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The description a storage location edit sends: only a change, and an emptied one as "" (which clears it). The
 * server applies the update with `exclude_unset`, so a field left out keeps its value: until 2026-12-08 the dialog sent
 * `description || undefined`, and an emptied description stayed while the dialog said saved.
 */
export function changedDescription(next: string | undefined, before: string | null | undefined): string | undefined {
  const value = (next ?? '').trim();
  return value === (before ?? '').trim() ? undefined : value;
}

/**
 * The value an edit sends for an optional choice ("No parent", "All device types", an emptied id): only a change, and
 * a cleared one as null, which the server stores as none. Left out, the server keeps the old value.
 */
export function changedChoice(next: string | undefined, before: string | null | undefined): string | null | undefined {
  const value = (next ?? '').trim();
  if (value === (before ?? '').trim()) return undefined;
  return value === '' ? null : value;
}
