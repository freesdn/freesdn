// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useQuery } from '@tanstack/react-query';
import { discoveryApi } from '@/lib/api';

export const SCAN_HISTORY_KEY = ['discovery', 'scan-history'] as const;

/** The network scans the server still knows: newest first, those of the last hour, at most 20. */
export function useScanHistory() {
  return useQuery({
    queryKey: SCAN_HISTORY_KEY,
    queryFn: async () => (await discoveryApi.getScanHistory()).data,
    refetchInterval: 10000,
  });
}
