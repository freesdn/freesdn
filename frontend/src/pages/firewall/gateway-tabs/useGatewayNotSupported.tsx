// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback, useContext, type ReactNode } from 'react';
import { QueryClientContext, type QueryClient } from '@tanstack/react-query';
import { useParams } from 'react-router-dom';
import { GatewayNotSupported, GatewayReadFailed, GatewayReading, GatewayReturnedNone } from './GatewayLiveReadNotice';
import { useGatewayReadErrors } from './unsupportedGatewayReads';

/**
 * For a gateway tab table: ``emptyState={notSupported('routing-table')}`` shows "Not supported on this
 * gateway" when every named read answered 501, so an empty table only ever means an empty list.
 */
export function useGatewayNotSupported(): (...reads: string[]) => ReactNode | undefined {
  const { id } = useParams<{ id: string }>();
  const errors = useGatewayReadErrors(id);
  return useCallback(
    (...reads: string[]) =>
      reads.length > 0 && reads.every((r) => errors.get(r)?.unsupported) ? <div className="py-8 text-center"><GatewayNotSupported /></div> : undefined,
    [errors],
  );
}

function readPending(queryClient: QueryClient, id: string | undefined, read: string): boolean {
  const state = queryClient.getQueryState(['gateways', id, read]);
  return state?.status === 'pending' && state.fetchStatus === 'fetching';
}

/**
 * Whether any named read (the query key's third part) is still waiting for its first answer. For a count in a
 * card's description, which would otherwise read "0 configured" before the gateway replied.
 */
export function useGatewayReadPending(): (...reads: string[]) => boolean {
  const { id } = useParams<{ id: string }>();
  const queryClient = useContext(QueryClientContext);
  return useCallback(
    (...reads: string[]) => !!queryClient && reads.some((r) => readPending(queryClient, id, r)),
    [queryClient, id],
  );
}

/**
 * For an empty table or card whose read has no failure state of its own: "Not supported on this gateway" when
 * every named read answered 501, and "Could not read this from the gateway" with a Retry when one of them failed
 * (since fa2ae39f a failed device call answers 502/504, not an empty 200). The server's reason is not shown: a
 * failed read never reflects device diagnostics into the page. Otherwise undefined, and the caller shows its own
 * "none configured". While a read is still on its way it shows "Reading from the gateway".
 */
export function useGatewayReadNotice(): (...reads: string[]) => ReactNode | undefined {
  const { id } = useParams<{ id: string }>();
  const queryClient = useContext(QueryClientContext);
  const errors = useGatewayReadErrors(id);
  return useCallback(
    (...reads: string[]) => {
      if (reads.length === 0) return undefined;
      // Still asking: an empty list before the answer is not "none". The tab re-renders when the answer lands,
      // since its data comes from the same queries.
      if (queryClient && reads.some((r) => readPending(queryClient, id, r))) return <div className="py-6"><GatewayReading /></div>;
      if (reads.every((r) => errors.get(r)?.unsupported)) return <div className="py-8 text-center"><GatewayNotSupported /></div>;
      const failed = reads.filter((r) => errors.has(r) && !errors.get(r)?.unsupported);
      if (failed.length === 0) return undefined;
      const retry = queryClient
        ? () => failed.forEach((r) => void queryClient.refetchQueries({ queryKey: ['gateways', id, r] }))
        : undefined;
      return <div className="py-6"><GatewayReadFailed onRetry={retry} /></div>;
    },
    [errors, queryClient, id],
  );
}

/**
 * A gateway table's emptyState: the read notice above ("Not supported", "Could not read" with Retry), or, once the
 * read succeeded with nothing in it, "The gateway returned none." The generic "No items found ... will appear here
 * once added" said neither what was empty nor that FreeSDN had asked the device.
 */
export function useGatewayTableEmpty(): (...reads: string[]) => ReactNode {
  const readNotice = useGatewayReadNotice();
  return useCallback(
    (...reads: string[]) => readNotice(...reads) ?? <div className="py-8 text-center"><GatewayReturnedNone /></div>,
    [readNotice],
  );
}
