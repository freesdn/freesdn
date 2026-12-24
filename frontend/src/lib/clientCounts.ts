// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { EnterpriseAnalytics } from '@/lib/api';

type ClientNumbers = EnterpriseAnalytics['clients'];

/**
 * The clients online now, by how they are connected. `total` counts everybody seen in the chosen time (E1152):
 * what is left of it after the bands is not "wired", it holds the ones that went home.
 */
export function clientsOnlineBy(c: ClientNumbers | undefined) {
  const bandUnknown = c?.band_unknown ?? 0;
  const wireless = (c?.band_2g ?? 0) + (c?.band_5g ?? 0) + (c?.band_6g ?? 0) + bandUnknown;
  return { wireless, bandUnknown, wired: c?.wired ?? Math.max(0, (c?.online ?? 0) - wireless) };
}
