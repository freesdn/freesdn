// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { QueryClient } from '@tanstack/react-query';

/**
 * After a phone is added, removed or changed, refresh the phone lists and the phone counts on the fleet dashboard,
 * which keeps its answer for 15 seconds and reads again after 30.
 */
export function refreshPhones(queryClient: QueryClient) {
  return Promise.all([
    queryClient.invalidateQueries({ queryKey: ['voip-phones'] }),
    queryClient.invalidateQueries({ queryKey: ['voip-fleet-dashboard'] }),
  ]);
}
