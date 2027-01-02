// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback, useRef } from 'react';

/**
 * Says whether `id` is what the page shows now. An answer can arrive when another cluster or appliance was picked in
 * the meantime: it must not open that one's pending changes, nor close a window that was opened for it.
 */
export function useStillShown(shown: string | null | undefined): (id: string | null | undefined) => boolean {
  const ref = useRef(shown);
  ref.current = shown;
  return useCallback((id) => id === ref.current, []);
}
