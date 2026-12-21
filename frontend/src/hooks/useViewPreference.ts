// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback, useState } from 'react';

/**
 * A list's grid-or-table choice, kept in this browser like the column picker's choice (DataTable `storageKey`).
 *
 * The phones, discovery and firmware pages forgot it on every visit: someone who reads the phone list as a table
 * switched from the grid again each time. The choice is how this person likes to read the list, not part of where
 * they are, so it lasts across visits and reloads rather than per history entry (compare useRememberedState). A
 * stored value the page no longer offers falls back to `initial`.
 */
const PREFIX = 'freesdn-view:';

export function useViewPreference<T extends string>(
  name: string,
  initial: T,
  allowed: readonly T[],
): [T, (next: T) => void] {
  const [value, setValue] = useState<T>(() => {
    try {
      const raw = window.localStorage.getItem(PREFIX + name);
      return raw && (allowed as readonly string[]).includes(raw) ? (raw as T) : initial;
    } catch {
      return initial;
    }
  });
  const set = useCallback(
    (next: T) => {
      setValue(next);
      try {
        if (next === initial) window.localStorage.removeItem(PREFIX + name);
        else window.localStorage.setItem(PREFIX + name, next);
      } catch {
        // Private mode or blocked storage: the choice lasts for this visit only.
      }
    },
    [name, initial],
  );
  return [value, set];
}
