// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback, useMemo, useState } from 'react';

const key = (values: unknown) => JSON.stringify(values);

/** Whether two sets of form values would send the same request. */
export const sameValues = (one: unknown, other: unknown) => key(one) === key(other);

/**
 * What a connection test said, together with the values it was run with. A result speaks of those only: once the form
 * holds others it is not shown, also when it arrives after the change ("Connected" for an address never tested).
 */
export function useTestResult<T>() {
  const [said, setSaid] = useState<{ of: string; result: T } | null>(null);
  const set = useCallback((values: unknown, result: T) => setSaid({ of: key(values), result }), []);
  const clear = useCallback(() => setSaid(null), []);
  return useMemo(
    () => ({
      /** The result, while `values` are the ones it was run with. */
      of: (values: unknown): T | null => (said && said.of === key(values) ? said.result : null),
      set,
      clear,
    }),
    [said, set, clear],
  );
}
