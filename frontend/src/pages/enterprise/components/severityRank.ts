// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

const RANK: Record<string, number> = { info: 1, low: 2, medium: 3, warning: 3, high: 4, critical: 5 };

/** Sorts a severity column by how severe it is; the words sort critical, high, info, low, medium, warning. */
export function severityRank(severity: string | null | undefined): number {
  return RANK[severity?.toLowerCase() ?? ''] ?? 0;
}
