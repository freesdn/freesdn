// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * One pending timeout per slot. A "Saved" mark that clears itself after 2 s used a bare `setTimeout`, so a second
 * save that failed within those 2 s had its error cleared by the first save's timer (and a PBX sync started within
 * 5 s of the last one lost its progress card). `schedule` replaces the slot's pending timeout, `cancel` drops it,
 * and unmounting drops it too.
 */
import { useCallback, useEffect, useMemo, useRef } from 'react';

export interface TimeoutSlot {
  schedule: (fn: () => void, ms: number) => void;
  cancel: () => void;
}

export function useTimeoutSlot(): TimeoutSlot {
  const pending = useRef<number | undefined>(undefined);
  const cancel = useCallback(() => {
    if (pending.current !== undefined) {
      window.clearTimeout(pending.current);
      pending.current = undefined;
    }
  }, []);
  const schedule = useCallback(
    (fn: () => void, ms: number) => {
      cancel();
      pending.current = window.setTimeout(() => {
        pending.current = undefined;
        fn();
      }, ms);
    },
    [cancel],
  );
  useEffect(() => cancel, [cancel]);
  return useMemo(() => ({ schedule, cancel }), [schedule, cancel]);
}
