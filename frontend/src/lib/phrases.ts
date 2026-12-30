// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** "27 online, 1 not online" in a narrow cell: a line ends after a comma, not after the "1". */
export function keepPhrases(text: string): string {
  return text.replace(/([^,\s]) /g, '$1\u00a0');
}
