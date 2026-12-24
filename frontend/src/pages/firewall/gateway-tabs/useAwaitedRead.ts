// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback } from 'react';
import { useQueryClient } from '@tanstack/react-query';

/**
 * Whether a card that is read on a timer has to wait for its answer: the first one, one after a failed read (Retry),
 * and one after something was changed, when the last answer would mislead. A timed refresh in between keeps the last
 * answer on the page; the card was empty for a moment every 30 seconds. When the refresh fails, isError takes it away.
 */
export function useAwaitedRead(gatewayId: string | undefined) {
  const queryClient = useQueryClient();
  return useCallback(
    (read: string, query: { isPending: boolean; isFetching: boolean; isError: boolean }) =>
      query.isPending ||
      (query.isFetching && (query.isError || !!queryClient.getQueryState(['gateways', gatewayId, read])?.isInvalidated)),
    [queryClient, gatewayId],
  );
}
