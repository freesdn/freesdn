// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useQuery } from '@tanstack/react-query';
import { systemApi } from '@/lib/api';
import type { SyncKind } from '@/lib/syncFloor';

/** The shortest sync interval this server keeps, in seconds; undefined where it does not tell (an older server). */
export function useSyncFloor(kind: SyncKind): number | undefined {
  const { data } = useQuery({
    queryKey: ['system-sync-intervals'],
    queryFn: () => systemApi.getSyncIntervals().then((r) => r.data),
    staleTime: Infinity,
    retry: false,
  });
  const floor = kind === 'controller' ? data?.controller_min_seconds : data?.gateway_min_seconds;
  return typeof floor === 'number' && Number.isFinite(floor) ? floor : undefined;
}
