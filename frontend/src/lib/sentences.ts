// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** Two or more translated sentences as one text: a space between them, and none after a full-width stop (Chinese). */
export function sentences(...parts: string[]): string {
  return parts.filter(Boolean).reduce((all, part) => (all ? `${all}${/[。！？]$/.test(all) ? '' : ' '}${part}` : part), '');
}
