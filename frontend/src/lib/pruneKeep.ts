// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** The server's range for a Proxmox prune keep count (`PruneBackupsRequest`, the PBS prune and its preview). */
export const PRUNE_KEEP_MAX = 365;

/**
 * A keep field's text as the count to send: a whole number from 1 to 365, or undefined for an empty field or 0 (not
 * set). Anything else is `keepFieldBad`: parseInt sent "2.5" as 2 and 400 went to the server, which refused it.
 */
export function keepCount(text: string): number | undefined {
  const v = text.trim();
  if (!/^\d+$/.test(v)) return undefined;
  const n = Number(v);
  return n >= 1 && n <= PRUNE_KEEP_MAX ? n : undefined;
}

export const keepFieldBad = (text: string): boolean => {
  const v = text.trim();
  return v !== '' && !(/^\d+$/.test(v) && Number(v) <= PRUNE_KEEP_MAX);
};
