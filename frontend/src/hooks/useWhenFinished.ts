// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, useRef } from 'react';

/**
 * Calls `onFinished` when fewer are under way than before: the lists beside a job do not poll, and kept what they
 * showed before it ended. `underWay` is undefined until the server has answered.
 */
export function useWhenFinished(underWay: number | undefined, onFinished: () => void): void {
  const before = useRef<number | undefined>(undefined);
  useEffect(() => {
    if (underWay === undefined) return;
    const was = before.current ?? 0;
    before.current = underWay;
    if (underWay < was) onFinished();
  }, [underWay, onFinished]);
}
