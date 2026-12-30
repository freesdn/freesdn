// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, useState } from 'react';

/** Below Tailwind's `sm`: the same line at which cards tighten and pinned table buttons lose their words. */
const PHONE = '(max-width: 639.98px)';

/** True while the window is as narrow as a phone. Only for what CSS cannot do, such as the order of table columns. */
export function useIsPhone(): boolean {
  const [isPhone, setIsPhone] = useState(() => window.matchMedia(PHONE).matches);
  useEffect(() => {
    const query = window.matchMedia(PHONE);
    const update = () => setIsPhone(query.matches);
    update();
    query.addEventListener('change', update);
    return () => query.removeEventListener('change', update);
  }, []);
  return isPhone;
}
