// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { Query, QueryClient } from '@tanstack/react-query';

/**
 * A read that failed and never brought anything stays failed on screen while it is tried again.
 *
 * TanStack Query forgets the error as soon as the next try starts. So a page that polls went from its error to the
 * skeleton and back at every poll, and "Try again" vanished under the operator's focus. Here the error stays until a
 * read succeeds; `isFetching` still says that a try is under way. A page that is left and opened again starts afresh.
 */
export function keepFailedRead(client: QueryClient): QueryClient {
  const failures = new WeakMap<Query, Error>();
  client.getQueryCache().subscribe((event) => {
    const { query } = event;
    if (event.type === 'observerRemoved' && query.getObserversCount() === 0) failures.delete(query);
    if (event.type !== 'updated') return;
    const { action } = event;
    const { status } = query.state;
    if (action.type === 'error') {
      // Failed after the page was left: whoever opens it next has not seen this error.
      if (query.getObserversCount() > 0) failures.set(query, action.error);
    } else if (status === 'success' || (status === 'pending' && action.type === 'setState')) {
      failures.delete(query); // read at last, or reset by the page
    } else if (action.type === 'fetch' && status === 'pending' && query.getObserversCount() > 0) {
      const error = failures.get(query);
      if (error) query.setState({ status: 'error', error });
    }
  });
  return client;
}
