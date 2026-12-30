// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { vendorLabel } from '@/components/ui/type-badge';

/**
 * Device counts per maker, under the name people know. The server counts the raw word, and two ways into the
 * inventory write it differently: "OPNsense 1" and "opnsense 1" stood next to each other as two makers.
 */
export function makerCounts(rows: Array<{ name: string; count: number }> | null | undefined): Array<{ name: string; count: number }> {
  const byName = new Map<string, number>();
  for (const { name, count } of rows ?? []) {
    const label = vendorLabel(name);
    byName.set(label, (byName.get(label) ?? 0) + count);
  }
  // The server sends the largest first; a sum can move up.
  return [...byName].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count);
}
