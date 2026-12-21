// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback, useState, type Dispatch, type SetStateAction } from 'react';
import { PREFIX, entryKey, read, write } from './useRememberedSearch';

/**
 * `useState` for a list page's filter (status, type, severity...) or page number, remembered for its place in the
 * browser history like the page's search text (see useRememberedSearch): Back from a row or a reload returns the
 * list as it was left; a new visit starts at `initial`.
 */
export function useRememberedState<T extends string | number>(
  name: string,
  initial: T,
): [T, Dispatch<SetStateAction<T>>] {
  const [key] = useState(() => `${PREFIX}${entryKey()}:state:${name}`);
  const [value, setValue] = useState<T>(() => {
    const raw = read(key);
    if (raw === null) return initial;
    if (typeof initial === 'number') {
      const n = Number(raw);
      return (Number.isSafeInteger(n) && n >= 0 ? n : initial) as T;
    }
    return raw as T;
  });
  const set = useCallback<Dispatch<SetStateAction<T>>>(
    (next) =>
      setValue((prev) => {
        const v = typeof next === 'function' ? next(prev) : next;
        write(key, v === initial ? '' : String(v));
        return v;
      }),
    [key, initial],
  );
  return [value, set];
}
