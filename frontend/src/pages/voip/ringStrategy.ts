// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { TFunction } from 'i18next';
import { humanizeValue } from '@/lib/statusText';

/**
 * A FreePBX ring group or queue strategy (`ringall`, `ringall-prim`, `leastrecent`, `rrmemory`...) in the names
 * FreePBX's own admin uses, in the reader's language. Five places printed the code ("ringall") or humanised it
 * ("Leastrecent"). An unknown strategy is humanised; none is FreePBX's default, ring all.
 */
export function ringStrategyLabel(t: TFunction, strategy: string | null | undefined): string {
  const s = strategy || 'ringall';
  return t(`voip:ringStrategies.${s}`, { defaultValue: humanizeValue(s) });
}
