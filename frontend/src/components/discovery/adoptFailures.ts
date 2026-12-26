// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { BulkAdoptResponse } from '@/lib/api';

/** Why hosts of a bulk adoption were not adopted, in the server's words: "192.0.2.4, 192.0.2.5: why". */
export function adoptFailures(results: BulkAdoptResponse['results'] | undefined): string {
  const byReason = new Map<string, string[]>();
  for (const { ip_address, error } of results ?? []) {
    if (error) byReason.set(error, [...(byReason.get(error) ?? []), ip_address]);
  }
  return [...byReason].map(([why, hosts]) => `${hosts.join(', ')}: ${why}`).join('\n');
}
