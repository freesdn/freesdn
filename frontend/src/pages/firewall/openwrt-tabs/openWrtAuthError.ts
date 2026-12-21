// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { getApiErrorMessage } from '@/lib/api';

/**
 * Whether a failed OpenWrt read failed on its login, so the tab can say the device's credentials need saving. Every
 * failure there is a plain 502 with a string detail (no code to match), so the text is read: "OpenWRT login failed,
 * invalid credentials", "OpenWRT authentication failed", and the backend's hidden text for an error that may hold a
 * credential ("The error text is hidden: it may contain a credential."), which would otherwise drop the hint.
 */
export function isOpenWrtAuthError(error: unknown): boolean {
  if (!error) return false;
  const text = getApiErrorMessage(error).toLowerCase();
  return ['auth', 'login', 'credential'].some((word) => text.includes(word));
}
