// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { QueryClient } from '@tanstack/react-query';

/**
 * After a phone is added, removed or changed, refresh the phone lists and the phone counts on the VoIP overview.
 * Reads are cached for 5 minutes; until 2026-12-08 the phone pages refreshed only the lists, so the overview kept
 * the old totals and status counts.
 */
export function refreshPhones(queryClient: QueryClient) {
  return Promise.all([
    queryClient.invalidateQueries({ queryKey: ['voip-phones'] }),
    queryClient.invalidateQueries({ queryKey: ['voip-phone-stats'] }),
  ]);
}
