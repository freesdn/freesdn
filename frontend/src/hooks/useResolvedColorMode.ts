// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, useState } from 'react';
import { useUIStore } from '@/stores';

/**
 * The theme actually shown ('system' resolved through prefers-color-scheme), for libraries that keep their
 * own light/dark switch. React Flow defaults to colorMode="light" and puts a `light` class on its wrapper,
 * which resets the theme tokens inside the graph: dark-mode nodes then draw near-black text. Every
 * <ReactFlow> takes colorMode={useResolvedColorMode()}.
 */
export function useResolvedColorMode(): 'dark' | 'light' {
  const { theme } = useUIStore();
  const [systemPrefersDark, setSystemPrefersDark] = useState(
    () => window.matchMedia('(prefers-color-scheme: dark)').matches,
  );
  useEffect(() => {
    const mql = window.matchMedia('(prefers-color-scheme: dark)');
    const handler = (e: MediaQueryListEvent) => setSystemPrefersDark(e.matches);
    mql.addEventListener('change', handler);
    return () => mql.removeEventListener('change', handler);
  }, []);
  return theme === 'system' ? (systemPrefersDark ? 'dark' : 'light') : theme;
}
