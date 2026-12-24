// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback, useMemo, useRef } from 'react';

import { useAskedRequest } from './useAskedRequest';

/**
 * Requests that send a typed login to an address. The server asks first when the address is a public one
 * (`useAskedRequest`). One yes counts for that address: to test it, to read its sites, to add it. Another address is
 * asked about again, and so is the same one after `forget`. A "no" resolves to undefined.
 */
export function useLoginToHost() {
  const ask = useAskedRequest();
  const agreed = useRef<string | null>(null);
  const send = useCallback(<T,>(host: string, request: (confirmed: boolean) => Promise<T>): Promise<T | undefined> => {
    if (host && agreed.current === host) return request(true);
    return ask((confirmed) => {
      if (confirmed) agreed.current = host;
      return request(confirmed);
    });
  }, [ask]);
  const forget = useCallback(() => { agreed.current = null; }, []);
  return useMemo(() => ({ send, forget }), [send, forget]);
}
