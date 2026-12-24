// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback, useContext, useMemo, useSyncExternalStore } from 'react';
import { QueryClientContext, notifyManager } from '@tanstack/react-query';
import { isNotSupportedError } from '@/lib/api/liveRead';

/** How a gateway read's last answer failed: the adapter cannot answer it (501), or the read failed (502, 504...). */
export interface GatewayReadError {
  unsupported: boolean;
  /** Shown right now: a read of another tab keeps its last failure in the cache. */
  active: boolean;
  /** An earlier answer is still on the page. */
  kept: boolean;
}

/**
 * The reads of this gateway (``['gateways', id, <read>]``) whose last answer was an error, by read. Watched from
 * the query cache so the 66 reads on the gateway page need no per-query plumbing. Since fa2ae39f a read the device
 * fails answers 502/504 instead of an empty 200, so an empty table no longer has to mean "none". Outside a
 * QueryClientProvider (a tab rendered on its own) nothing has failed.
 */
export function useGatewayReadErrors(gatewayId: string | undefined): ReadonlyMap<string, GatewayReadError> {
  const queryClient = useContext(QueryClientContext);
  // Notifications are batched out of the render phase, as React Query's own hooks do (a cache change can land
  // while another component renders).
  const subscribe = useCallback(
    (onChange: () => void) => (queryClient ? queryClient.getQueryCache().subscribe(notifyManager.batchCalls(onChange)) : () => undefined),
    [queryClient],
  );
  const snapshot = useCallback(() => {
    if (!gatewayId || !queryClient) return '[]';
    return JSON.stringify(
      queryClient
        .getQueryCache()
        .findAll({ queryKey: ['gateways', gatewayId] })
        .filter((q) => q.state.status === 'error' && typeof q.queryKey[2] === 'string')
        .map((q): [string, GatewayReadError] => [
          String(q.queryKey[2]),
          { unsupported: isNotSupportedError(q.state.error), active: q.isActive(), kept: q.state.data !== undefined },
        ])
        .sort(([a], [b]) => a.localeCompare(b)),
    );
  }, [queryClient, gatewayId]);
  const json = useSyncExternalStore(subscribe, snapshot, snapshot);
  return useMemo(() => new Map(JSON.parse(json) as [string, GatewayReadError][]), [json]);
}

/**
 * The reads of this gateway whose last answer was a 501: the adapter cannot answer them at all (13ae890a).
 */
export function useUnsupportedGatewayReads(gatewayId: string | undefined): ReadonlySet<string> {
  const errors = useGatewayReadErrors(gatewayId);
  return useMemo(() => new Set([...errors].filter(([, e]) => e.unsupported).map(([read]) => read)), [errors]);
}
