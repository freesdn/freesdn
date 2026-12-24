// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { readAllCameras } from './readAllCameras';

export interface NamedCamera { id: string; name: string; site_id?: string | null; nvr_id?: string | null }

/**
 * Every camera the user may see, whatever site is chosen or filter is set. Events come from all of them, so looking
 * their names up in the cameras of one site or page made the rest "Unknown camera"; and deleting an NVR deletes its
 * cameras, on whatever page of the list they are.
 */
export function useAllCameras(enabled = true) {
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['cameras', 'all-for-events'],
    queryFn: () => readAllCameras({}),
    enabled,
    staleTime: 60_000,
  });
  const cameras = useMemo(() => (data?.items ?? []) as NamedCamera[], [data]);
  // Ids in lower case, so a difference in case between the two reads does not hide a name.
  const byId = useMemo(() => new Map(cameras.map((c) => [String(c.id).trim().toLowerCase(), c])), [cameras]);
  const find = useMemo(() => (id: unknown) => byId.get(String(id).trim().toLowerCase()), [byId]);
  return { cameras, find, isLoading, isError, error, isRead: !!data, refetch };
}
