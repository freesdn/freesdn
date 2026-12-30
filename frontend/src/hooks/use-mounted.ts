// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Whether the component is still there, for what happens after an awaited wait: no state is set once it is gone. In a
 * browser React ignores that; in a test whose file has ended there is no `window` any more, and the run fails.
 */
import { useEffect, useRef, type RefObject } from 'react';

export function useMounted(): RefObject<boolean> {
  const mounted = useRef(true);
  useEffect(() => {
    // Strict mode runs the clean-up once while the component stays.
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  return mounted;
}
